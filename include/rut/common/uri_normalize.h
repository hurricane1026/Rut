#pragma once

#include "rut/common/forward_target.h"
#include "rut/common/range_int.h"
#include "rut/common/types.h"

namespace rut {
// RFC 3986 path normalization for an explicitly selected policy. Query bytes
// remain opaque. Output may equal input; other overlapping views are unsupported.
// The caller reserves at least input.len bytes and owns the output lifetime.
[[nodiscard]] inline bool normalize_forward_target(Str input,
                                                   char* output,
                                                   i64 capacity,
                                                   i64* length) {
    if (length == nullptr) return false;
    *length = 0;
    if (capacity < 0 || !forward_target_valid(input) || output == nullptr ||
        capacity < input.len.value())
        return false;
    using Count = range_int<0, kMaxForwardTargetBytes + 1>;
    using Length = range_int<1, kMaxForwardTargetBytes + 1>;
    using Nibble = range_int<0, 16>;
    using Index = range_int<0, kMaxForwardTargetBytes>;
    Length input_length;
    if (!input_length.try_set(input.len.value())) return false;
    auto hex = [](u8 value) -> Nibble {
        range_int<'0', '9' + 1> digit;
        if (digit.try_set(value)) return digit - range_constant<'0'>();
        range_int<'a', 'f' + 1> lower;
        if (lower.try_set(value)) return lower - range_constant<'a' - 10>();
        range_int<'A', 'F' + 1> upper;
        if (upper.try_set(value)) return upper - range_constant<'A' - 10>();
        return range_constant<0>();
    };
    auto unreserved = [](u8 value) {
        return (value >= 'a' && value <= 'z') || (value >= 'A' && value <= 'Z') ||
               (value >= '0' && value <= '9') || value == '-' || value == '.' || value == '_' ||
               value == '~';
    };
    static constexpr char kHex[] = "0123456789ABCDEF";
    Length path_end = input_length;
    const auto* query =
        reinterpret_cast<const char*>(__builtin_memchr(input.ptr, '?', input_length.to_u64()));
    if (query && !path_end.try_set(query - input.ptr)) return false;
    const auto query_length = (input_length - path_end).max(range_constant<0>());

    Count decoded;
    Count input_position;
    while (input_position < path_end.value()) {
        Index input_slot;
        if (!input_slot.try_set(input_position.value())) return false;
        const auto remaining = (path_end - input_slot).max(range_constant<0>());
        const auto* percent = reinterpret_cast<const char*>(
            __builtin_memchr(input.ptr + input_slot.index(), '%', remaining.to_u64()));
        Count run_end = path_end;
        if (percent && !run_end.try_set(percent - input.ptr)) return false;
        const auto plain_size = (run_end - input_position).max(range_constant<0>());
        const auto output_begin = decoded;
        // Decoding never overtakes consumed input, including exact in-place use.
        if (!decoded.try_set_at_most(decoded + plain_size, run_end)) return false;
        if (plain_size > 0) {
            Index destination;
            if (!destination.try_set_at_most(output_begin, decoded - range_constant<1>()))
                return false;
            __builtin_memmove(
                output + destination.index(), input.ptr + input_slot.index(), plain_size.to_u64());
        }
        input_position = run_end;
        if (input_position == path_end.value()) break;

        range_int<0, kMaxForwardTargetBytes - 2> triplet;
        if (!triplet.try_set(input_position.value()) ||
            triplet + range_constant<2>() >= path_end.value())
            return false;
        const auto high = hex(byte_value(input.ptr[(triplet + range_constant<1>()).index()]));
        const auto low = hex(byte_value(input.ptr[(triplet + range_constant<2>()).index()]));
        const auto value = high * range_constant<16>() + low;
        const Count consumed = triplet + range_constant<3>();
        if (unreserved(value.to<u8>())) {
            if (!decoded.try_set_at_most(decoded + range_constant<1>(), consumed)) return false;
            const auto begin = decoded.max(range_constant<1>()) - range_constant<1>();
            reinterpret_cast<u8*>(output)[begin.index()] = value.to<u8>();
        } else {
            if (!decoded.try_set_at_most(decoded + range_constant<3>(), consumed)) return false;
            const auto begin = decoded.max(range_constant<3>()) - range_constant<3>();
            output[begin.index()] = '%';
            output[(begin + range_constant<1>()).index()] = high.at(kHex);
            output[(begin + range_constant<2>()).index()] = low.at(kHex);
        }
        input_position = consumed;
    }

    Length decoded_size;
    if (!decoded_size.try_set(decoded.value())) return false;
    bool trailing_slash =
        decoded_size > 1 && output[(decoded_size - range_constant<1>()).index()] == '/';
    Count write = range_constant<1>();
    Count read = range_constant<1>();
    while (read < decoded_size.value()) {
        while (read < decoded_size.value()) {
            Index cursor;
            if (!cursor.try_set(read.value())) return false;
            if (output[cursor.index()] != '/') break;
            read = cursor + range_constant<1>();
        }
        if (read == decoded_size.value()) break;
        Index begin;
        if (!begin.try_set(read.value())) return false;
        while (read < decoded_size.value()) {
            Index cursor;
            if (!cursor.try_set(read.value())) return false;
            if (output[cursor.index()] == '/') break;
            read = cursor + range_constant<1>();
        }
        const auto segment_size = (read - begin).max(range_constant<0>());
        const bool dot = segment_size == 1 && output[begin.index()] == '.';
        bool parent = false;
        if (segment_size == 2 && output[begin.index()] == '.') {
            Index second;
            if (!second.try_set((begin + range_constant<1>()).value())) return false;
            parent = output[second.index()] == '.';
        }
        if (dot || parent) {
            if (read == decoded_size.value()) trailing_slash = true;
            if (parent && write > 1) {
                while (write > 1 &&
                       output[(write.max(range_constant<1>()) - range_constant<1>()).index()] !=
                           '/')
                    write = write.max(range_constant<1>()) - range_constant<1>();
                if (write > 1) write = write.max(range_constant<1>()) - range_constant<1>();
            }
            continue;
        }
        if (write > 1) {
            if (!write.try_set_at_most(write + range_constant<1>(), begin)) return false;
            const auto separator = write.max(range_constant<1>()) - range_constant<1>();
            output[separator.index()] = '/';
        }
        const auto segment_begin = write;
        Index destination;
        if (!write.try_set_at_most(write + segment_size, read) ||
            !destination.try_set_at_most(segment_begin, write - range_constant<1>()))
            return false;
        __builtin_memmove(
            output + destination.index(), output + begin.index(), segment_size.to_u64());
    }
    if (trailing_slash && write > 1) {
        if (!write.try_set_at_most(write + range_constant<1>(), decoded_size)) return false;
        const auto separator = write.max(range_constant<1>()) - range_constant<1>();
        output[separator.index()] = '/';
    }
    const auto query_begin = write;
    if (!write.try_set_at_most(write + query_length, input_length)) return false;
    if (query_length > 0) {
        Index source, destination;
        if (!source.try_set_at_most(path_end, input_length - range_constant<1>()) ||
            !destination.try_set_at_most(query_begin, write - range_constant<1>()))
            return false;
        __builtin_memmove(
            output + destination.index(), input.ptr + source.index(), query_length.to_u64());
    }
    *length = write.value();
    return true;
}
}  // namespace rut
