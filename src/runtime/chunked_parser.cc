#include "rut/runtime/chunked_parser.h"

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
                if (!is_http_tchar(c)) {
                    *consumed = pos.value();
                    return ChunkStatus::Error;
                }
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
                if (c == ':') {
                    state = State::TrailerLine;
                } else if (!is_http_tchar(c)) {
                    *consumed = pos.value();
                    return ChunkStatus::Error;
                }
                if (!advance()) {
                    *consumed = pos.value();
                    return ChunkStatus::Error;
                }
                break;
            }

            case State::TrailerLine: {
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
                if (c != '\n') {
                    *consumed = pos.value();
                    return ChunkStatus::Error;
                }
                // End of this trailer line, go back to check for more.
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
