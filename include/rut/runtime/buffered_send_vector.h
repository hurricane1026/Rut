#pragma once
#include "rut/common/checked_arithmetic.h"
#include "rut/common/range_int.h"
#include "rut/common/types.h"

#include <sys/socket.h>
#include <sys/uio.h>
namespace rut {
// Two committed spans, pinned by the connection's existing Send owner.
struct BufferedSendVector {
    msghdr message{};
    iovec parts[2]{};
    const u8* first_source = nullptr;
    const u8* second_source = nullptr;
    i64 first_size = 0;
    i64 total_size = 0;

    constexpr void clear() {
        first_source = second_source = nullptr;
        first_size = total_size = 0;
        message = {};
        parts[0] = {};
        parts[1] = {};
    }

    template <detail::RangeSetSource First, detail::RangeSetSource Second>
        requires(!__is_same(First, i64) || !__is_same(Second, i64))
    [[nodiscard]] constexpr bool bind(const u8* first,
                                      First first_len,
                                      const u8* second,
                                      Second second_len) {
        range_int<0> admitted_first;
        range_int<0> admitted_second;
        if (!admitted_first.try_set(first_len) || !admitted_second.try_set(second_len)) {
            clear();
            return false;
        }
        return bind(first, admitted_first.value(), second, admitted_second.value());
    }

    [[nodiscard]] constexpr bool bind(const u8* first,
                                      i64 first_len,
                                      const u8* second,
                                      i64 second_len) {
        size_t first_native = 0;
        size_t second_native = 0;
        i64 total = 0;
        if (first_len < 0 || second_len < 0 || (first_len != 0 && !first) ||
            (second_len != 0 && !second) || add_overflow(first_len, 0, &first_native) ||
            add_overflow(second_len, 0, &second_native) ||
            add_overflow(first_len, second_len, &total)) {
            clear();
            return false;
        }
        first_source = first;
        second_source = second;
        first_size = first_len;
        total_size = total;
        message = {};
        parts[0] = {const_cast<u8*>(first), first_native};
        parts[1] = {const_cast<u8*>(second), second_native};
        message.msg_iov = parts;
        message.msg_iovlen = 2;
        return true;
    }

    [[nodiscard]] constexpr bool matches(const u8* first, i64 total) const {
        i64 second_size = 0;
        return first != nullptr && first_source == first && first_size >= 0 &&
               range_int{first_size}.max(range_constant<0>()).to_u64() == parts[0].iov_len &&
               second_source == parts[1].iov_base && total_size == total &&
               message.msg_iov == parts && message.msg_iovlen == 2 && parts[0].iov_base == first &&
               parts[0].iov_len != 0 && parts[1].iov_base != nullptr && parts[1].iov_len != 0 &&
               !sub_overflow(total, first_size, &second_size) && second_size >= 0 &&
               parts[1].iov_len == range_int{second_size}.max(range_constant<0>()).to_u64();
    }

    [[nodiscard]] constexpr bool advance(i64 n) {
        using Length = range_int<0, kI64ExclusiveEnd>;
        Length request, first, total;
        if (!request.try_set(n) || !first.try_set(first_size) || !total.try_set(total_size) ||
            total < first.value())
            return false;
        using PartIndex = range_int<0, 2>;
        range_int<0, 3> index;
        if (message.msg_iov == parts && message.msg_iovlen == 2)
            index = range_constant<0>();
        else if (message.msg_iov == parts + 1 && message.msg_iovlen == 1)
            index = range_constant<1>();
        else if (message.msg_iov == parts + 2 && message.msg_iovlen == 0)
            index = range_constant<2>();
        else
            return false;
        const Length original[2] = {first, (total - first).max(range_constant<0>())};
        const u8* sources[2] = {first_source, second_source};
        Length remaining[2]{};
        using BodyPosition = range_int<0, INT64_MAX>;
        static constexpr auto part_pointer = [](const u8* source, Length position) {
            if (position == 0) return source;
            BodyPosition origin;
            // A valid position at INT64_MAX is an exhausted span's endpoint.
            return origin.try_set(position.value()) ? source + origin.index()
                                                    : source + position.index();
        };
        auto validate_part = [&](PartIndex part) {
            const auto& span = part.at(parts);
            const auto original_length = part.at(original);
            const u8* source = part.at(sources);
            auto& admitted = part.at(remaining);
            if (!admitted.try_set(span.iov_len) || admitted > original_length.value() ||
                (original_length != 0 && !source) || (part < index.value() && admitted != 0) ||
                (part > index.value() && admitted != original_length.value()))
                return false;
            const auto position = (original_length - admitted).max(range_constant<0>());
            const u8* expected = part_pointer(source, position);
            return span.iov_base == expected;
        };
        if (!validate_part(range_constant<0>()) || !validate_part(range_constant<1>()))
            return false;
        i64 available = 0;
        if (add_overflow(remaining[0].value(), remaining[1].value(), &available) ||
            request > available)
            return false;
        if (request == 0) return true;
        iovec next_parts[2] = {parts[0], parts[1]};
        Length unsent = request;
        auto next_index = index;
        auto advance_part = [&] [[nodiscard]] (PartIndex cursor) {
            const auto available_in_part = cursor.at(remaining);
            const auto kStep = unsent.min(available_in_part);
            const auto after = (available_in_part - kStep).max(range_constant<0>());
            const auto position = (cursor.at(original) - after).max(range_constant<0>());
            size_t native_remaining = 0;
            if (!after.try_to_unsigned(&native_remaining)) return false;
            const u8* source = cursor.at(sources);
            auto& next = cursor.at(next_parts);
            next.iov_base = const_cast<u8*>(part_pointer(source, position));
            next.iov_len = native_remaining;
            unsent = (unsent - kStep).max(range_constant<0>());
            if (after == 0) next_index = cursor + range_constant<1>();
            return true;
        };
        if (unsent != 0 && next_index == 0 && !advance_part(range_constant<0>())) return false;
        if (unsent != 0 && next_index == 1 && !advance_part(range_constant<1>())) return false;
        if (unsent != 0) return false;
        parts[0] = next_parts[0];
        parts[1] = next_parts[1];
        message.msg_iov = parts + next_index.index();
        message.msg_iovlen = next_index == 0 ? 2 : next_index == 1 ? 1 : 0;
        return true;
    }
};
}  // namespace rut
