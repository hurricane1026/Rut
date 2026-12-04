#include "rut/runtime/chunked_parser.h"

#include "rut/common/range_int.h"

namespace rut {
namespace {

using HexDigit = range_int<0, 16>;

[[nodiscard]] bool hex_digit(u8 c, HexDigit* out) {
    range_int<0, 10> digit;
    if (digit.try_set((range_int{c} - range_int<'0', '0' + 1>{}).value())) {
        *out = digit;
        return true;
    }
    range_int<0, 6> letter;
    if (!letter.try_set((range_int{c | 0x20} - range_int<'a', 'a' + 1>{}).value())) return false;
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
    i64 pos = 0;

    while (pos < length.value()) {
        u8 c = input[pos];

        switch (state) {
            case State::Size: {
                HexDigit digit;
                if (hex_digit(c, &digit)) {
                    using Prefix = range_int<0, range_int{INT64_MAX / 16}.template to<i64>() + 1>;
                    Prefix prefix;
                    if (!prefix.try_set(chunk_remaining)) {
                        *consumed = pos;
                        return ChunkStatus::Error;
                    }
                    chunk_remaining = (prefix.scaled_by<16>() + digit).template to<i64>();
                    has_digits = true;
                    pos++;
                } else if (c == '\r') {
                    if (!has_digits) {
                        *consumed = pos;
                        return ChunkStatus::Error;
                    }
                    state = State::SizeLF;
                    pos++;
                } else if (c == ';') {
                    if (!has_digits) {
                        *consumed = pos;
                        return ChunkStatus::Error;
                    }
                    state = State::Extension;
                    pos++;
                } else {
                    *consumed = pos;
                    return ChunkStatus::Error;
                }
                break;
            }

            case State::SizeLF: {
                if (c != '\n') {
                    *consumed = pos;
                    return ChunkStatus::Error;
                }
                pos++;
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
                }
                pos++;
                break;
            }

            case State::Data: {
                // Bulk copy: consume min(remaining input, chunk_remaining).
                range_int<0, kI64ExclusiveEnd> cursor;
                if (!cursor.try_set(pos)) {
                    *consumed = pos;
                    return ChunkStatus::Error;
                }
                range_int<0, kI64ExclusiveEnd> remaining;
                if (!remaining.try_set(chunk_remaining)) {
                    *consumed = pos;
                    return ChunkStatus::Error;
                }
                range_int<0, kI64ExclusiveEnd> available;
                if (!available.try_set((length - cursor).value())) {
                    *consumed = pos;
                    return ChunkStatus::Error;
                }
                const auto taken = available.min(remaining);
                const auto unconsumed = (available - taken).max(range_constant<0>());
                const auto next = (length - unconsumed).max(range_constant<0>());
                const auto left = (remaining - taken).max(range_constant<0>());
                *out_start = pos;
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
                    *consumed = pos;
                    return ChunkStatus::Error;
                }
                state = State::DataLF;
                pos++;
                break;
            }

            case State::DataLF: {
                if (c != '\n') {
                    *consumed = pos;
                    return ChunkStatus::Error;
                }
                state = State::Size;
                chunk_remaining = 0;
                has_digits = false;
                pos++;
                break;
            }

            case State::Trailer: {
                if (c == '\r') {
                    state = State::TrailerLF;
                    pos++;
                    break;
                }
                // Non-\r: start of a trailer header line.
                state = State::TrailerLine;
                pos++;
                break;
            }

            case State::TrailerLF: {
                if (c != '\n') {
                    *consumed = pos;
                    return ChunkStatus::Error;
                }
                pos++;
                state = State::Complete;
                *consumed = pos;
                return ChunkStatus::Done;
            }

            case State::TrailerLine: {
                if (c == '\r') {
                    state = State::TrailerLineLF;
                }
                pos++;
                break;
            }

            case State::TrailerLineLF: {
                if (c != '\n') {
                    *consumed = pos;
                    return ChunkStatus::Error;
                }
                // End of this trailer line, go back to check for more.
                state = State::Trailer;
                pos++;
                break;
            }

            case State::Complete: {
                *consumed = pos;
                return ChunkStatus::Done;
            }
        }
    }

    *consumed = pos;
    return ChunkStatus::NeedMore;
}

}  // namespace rut
