#include "rut/runtime/chunked_parser.h"

#include "rut/common/checked_index_range.h"
#include "rut/common/http_header_validation.h"
#include "rut/common/range_int.h"

namespace rut {
namespace {

using HexDigit = range_int<0, 16>;

[[nodiscard]] bool is_valid_chunk_line_byte(u8 c) {
    return c == '\t' || (c >= 0x20 && c != 0x7f);
}

[[nodiscard]] bool hex_digit(u8 c, HexDigit* out) {
    range_int<0, 10> digit;
    if (digit.try_set((range_int{c} - range_int<'0', '0' + 1>{}).value())) {
        *out = digit;
        return true;
    }
    range_int<0, 6> letter;
    if (!letter.try_set((range_int{c | 0x20u} - range_int<'a', 'a' + 1>{}).value())) return false;
    *out = letter + range_int<10, 11>{};
    return true;
}

[[nodiscard]] u8 ascii_lower(u8 c) {
    if (c >= 'A' && c <= 'Z') return bounded_remainder<256>(c | 0x20u).to<u8>();
    return c;
}

[[nodiscard]] bool eq_lower_literal(const u8* buf, i64 len, const char* lit, i64 lit_len) {
    if (len != lit_len) return false;
    checked_index_range<ChunkedParser::kTrailerNameCaptureCap> indices;
    if (!decltype(indices)::try_make(len, &indices)) return false;
    for (const auto i : indices) {
        if (buf[i.index()] != byte_value(lit[i.index()])) return false;
    }
    return true;
}

// RFC 9110 §6.5.1 / RFC 9112 §7.1.2: reject framing, routing, hop-by-hop, and
// authentication headers in chunked trailers.
[[nodiscard]] bool is_forbidden_chunk_trailer_name(const u8* lower_buf, i64 len) {
    if (len <= 0 || len > ChunkedParser::kTrailerNameCaptureCap) return false;
    switch (len) {
        case 2:
            return eq_lower_literal(lower_buf, len, "te", 2);
        case 4:
            return eq_lower_literal(lower_buf, len, "host", 4);
        case 7:
            return eq_lower_literal(lower_buf, len, "trailer", 7) ||
                   eq_lower_literal(lower_buf, len, "upgrade", 7);
        case 10:
            return eq_lower_literal(lower_buf, len, "connection", 10) ||
                   eq_lower_literal(lower_buf, len, "keep-alive", 10);
        case 13:
            return eq_lower_literal(lower_buf, len, "authorization", 13);
        case 14:
            return eq_lower_literal(lower_buf, len, "content-length", 14);
        case 16:
            return eq_lower_literal(lower_buf, len, "proxy-connection", 16);
        case 17:
            return eq_lower_literal(lower_buf, len, "transfer-encoding", 17);
        case 18:
            return eq_lower_literal(lower_buf, len, "proxy-authenticate", 18);
        case 19:
            return eq_lower_literal(lower_buf, len, "proxy-authorization", 19);
        default:
            return false;
    }
}

template <i64 Limit, typename Counter>
[[nodiscard]] bool increment_bounded(Counter* counter) {
    range_int<0, Limit> current;
    if (!current.try_set(*counter)) return false;
    const auto next = current + range_constant<1>();
    return next.to(counter);
}
}  // namespace

[[nodiscard]] ChunkStatus ChunkedParser::feed(
    const u8* input, i64 in_len, i64* consumed, i64* out_start, i64* out_len) {
    range_int<0, kI64ExclusiveEnd> length;
    if (!length.try_set(in_len)) {
        *consumed = 0;
        return ChunkStatus::Error;
    }
    range_int<0, kI64ExclusiveEnd> pos;

    while (pos < length.value()) {
        range_int<0, INT64_MAX> body_pos;
        if (!body_pos.try_set(pos.value())) {
            *consumed = pos.value();
            return ChunkStatus::Error;
        }
        const auto advance = [&]() {
            const auto next = body_pos + range_constant<1>();
            return pos.try_set(next.value());
        };
        const u8 c = input[body_pos.index()];

        switch (state) {
            case State::Size: {
                HexDigit digit;
                if (hex_digit(c, &digit)) {
                    using Prefix = range_int<0, range_int{INT64_MAX / 16}.template to<i64>() + 1>;
                    Prefix prefix;
                    if (!prefix.try_set(chunk_remaining)) {
                        *consumed = pos.value();
                        return ChunkStatus::Error;
                    }
                    chunk_remaining = (prefix.scaled_by<16>() + digit).template to<i64>();
                    has_digits = true;
                    if (!advance()) {
                        *consumed = pos.value();
                        return ChunkStatus::Error;
                    }
                } else if (c == '\r') {
                    if (!has_digits) {
                        *consumed = pos.value();
                        return ChunkStatus::Error;
                    }
                    state = State::SizeLF;
                    if (!advance()) {
                        *consumed = pos.value();
                        return ChunkStatus::Error;
                    }
                } else if (c == ';') {
                    if (!has_digits) {
                        *consumed = pos.value();
                        return ChunkStatus::Error;
                    }
                    extension_bytes = 0;
                    state = State::Extension;
                    if (!advance()) {
                        *consumed = pos.value();
                        return ChunkStatus::Error;
                    }
                } else {
                    *consumed = pos.value();
                    return ChunkStatus::Error;
                }
                break;
            }

            case State::SizeLF: {
                if (c != '\n') {
                    *consumed = pos.value();
                    return ChunkStatus::Error;
                }
                if (!advance()) {
                    *consumed = pos.value();
                    return ChunkStatus::Error;
                }
                if (chunk_remaining == 0) {
                    state = State::Trailer;
                } else {
                    state = State::Data;
                }
                break;
            }

            case State::Extension: {
                if (c == '\r') {
                    state = State::SizeLF;
                } else if (!is_valid_chunk_line_byte(c) ||
                           !increment_bounded<kMaxExtensionBytes>(&extension_bytes)) {
                    *consumed = pos.value();
                    return ChunkStatus::Error;
                }
                if (!advance()) {
                    *consumed = pos.value();
                    return ChunkStatus::Error;
                }
                break;
            }

            case State::Data: {
                // Bulk copy: consume min(remaining input, chunk_remaining).
                range_int<0, kI64ExclusiveEnd> cursor;
                if (!cursor.try_set(pos.value())) {
                    *consumed = pos.value();
                    return ChunkStatus::Error;
                }
                range_int<0, kI64ExclusiveEnd> remaining;
                if (!remaining.try_set(chunk_remaining)) {
                    *consumed = pos.value();
                    return ChunkStatus::Error;
                }
                range_int<0, kI64ExclusiveEnd> available;
                if (!available.try_set((length - cursor).value())) {
                    *consumed = pos.value();
                    return ChunkStatus::Error;
                }
                const auto taken = available.min(remaining);
                const auto unconsumed = (available - taken).max(range_constant<0>());
                const auto next = (length - unconsumed).max(range_constant<0>());
                const auto left = (remaining - taken).max(range_constant<0>());
                *out_start = pos.value();
                *out_len = taken.value();
                *consumed = next.value();
                chunk_remaining = left.value();
                if (chunk_remaining == 0) {
                    state = State::DataCR;
                }
                return ChunkStatus::Data;
            }

            case State::DataCR: {
                if (c != '\r') {
                    *consumed = pos.value();
                    return ChunkStatus::Error;
                }
                state = State::DataLF;
                if (!advance()) {
                    *consumed = pos.value();
                    return ChunkStatus::Error;
                }
                break;
            }

            case State::DataLF: {
                if (c != '\n') {
                    *consumed = pos.value();
                    return ChunkStatus::Error;
                }
                state = State::Size;
                chunk_remaining = 0;
                extension_bytes = 0;
                has_digits = false;
                if (!advance()) {
                    *consumed = pos.value();
                    return ChunkStatus::Error;
                }
                break;
            }

            case State::Trailer: {
                if (c == '\r') {
                    state = State::TrailerLF;
                    if (!advance()) {
                        *consumed = pos.value();
                        return ChunkStatus::Error;
                    }
                    break;
                }
                // Trailer lines are HTTP field lines and must start with a tchar
                // (rejects bare LF, NUL, control bytes, obs-fold, and empty names).
                if (!is_http_tchar(c) || !increment_bounded<kMaxTrailerCount>(&trailer_count) ||
                    !increment_bounded<kMaxTrailerBytes>(&trailer_bytes)) {
                    *consumed = pos.value();
                    return ChunkStatus::Error;
                }
                range_constant<0>().at(trailer_name_buf) = ascii_lower(c);
                trailer_name_len = 1;
                state = State::TrailerName;
                if (!advance()) {
                    *consumed = pos.value();
                    return ChunkStatus::Error;
                }
                break;
            }

            case State::TrailerLF: {
                if (c != '\n') {
                    *consumed = pos.value();
                    return ChunkStatus::Error;
                }
                if (!advance()) {
                    *consumed = pos.value();
                    return ChunkStatus::Error;
                }
                state = State::Complete;
                *consumed = pos.value();
                return ChunkStatus::Done;
            }

            case State::TrailerName: {
                if (!increment_bounded<kMaxTrailerBytes>(&trailer_bytes)) {
                    *consumed = pos.value();
                    return ChunkStatus::Error;
                }
                if (c == ':') {
                    if (is_forbidden_chunk_trailer_name(trailer_name_buf, trailer_name_len)) {
                        *consumed = pos.value();
                        return ChunkStatus::Error;
                    }
                    state = State::TrailerLine;
                } else if (!is_http_tchar(c)) {
                    *consumed = pos.value();
                    return ChunkStatus::Error;
                } else {
                    range_int<0, kMaxTrailerNameBytes> name_pos;
                    if (!name_pos.try_set(trailer_name_len)) {
                        *consumed = pos.value();
                        return ChunkStatus::Error;
                    }
                    range_int<0, kTrailerNameCaptureCap> capture_pos;
                    if (capture_pos.try_set(trailer_name_len)) {
                        capture_pos.at(trailer_name_buf) = ascii_lower(c);
                    }
                    if (!(name_pos + range_constant<1>()).to(&trailer_name_len)) {
                        *consumed = pos.value();
                        return ChunkStatus::Error;
                    }
                }
                if (!advance()) {
                    *consumed = pos.value();
                    return ChunkStatus::Error;
                }
                break;
            }

            case State::TrailerLine: {
                if (!increment_bounded<kMaxTrailerBytes>(&trailer_bytes)) {
                    *consumed = pos.value();
                    return ChunkStatus::Error;
                }
                if (c == '\r') {
                    state = State::TrailerLineLF;
                } else if (!is_valid_chunk_line_byte(c)) {
                    *consumed = pos.value();
                    return ChunkStatus::Error;
                }
                if (!advance()) {
                    *consumed = pos.value();
                    return ChunkStatus::Error;
                }
                break;
            }

            case State::TrailerLineLF: {
                if (!increment_bounded<kMaxTrailerBytes>(&trailer_bytes) || c != '\n') {
                    *consumed = pos.value();
                    return ChunkStatus::Error;
                }
                // End of this trailer line, go back to check for more.
                trailer_name_len = 0;
                state = State::Trailer;
                if (!advance()) {
                    *consumed = pos.value();
                    return ChunkStatus::Error;
                }
                break;
            }

            case State::Complete: {
                *consumed = pos.value();
                return ChunkStatus::Done;
            }
        }
    }

    *consumed = pos.value();
    return ChunkStatus::NeedMore;
}

}  // namespace rut
