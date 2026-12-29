#pragma once

#include "rut/common/range_int.h"
#include "rut/common/types.h"

namespace rut {
// Strict, complete IPv4 dotted-decimal text -> the network-order IP carrier
// used by req.remoteAddr. No allocation, terminator or input padding needed.
// Reject leading-zero octets and leave output unchanged on failure.
inline bool parse_ipv4_address(Str text, u32& output) {
    range_int<7, 16> text_length;
    if (!text.ptr || !text_length.try_set(text.len.value())) return false;
    using TextIndex = range_int<0, 15>;
    constexpr auto kOne = range_constant<1>();
    u8 octets[4];
    range_int<0, 16> pos;
    range_int<0, 4> part;
    do {
        range_int<0, 4> digit_count;
        range_int<0, 256> value;
        while (pos < text_length.value()) {
            TextIndex cursor;
            if (!cursor.try_set(pos.value())) return false;
            const u8 byte = byte_value(text.ptr[cursor.index()]);
            if (byte < '0' || byte > '9') break;
            if (digit_count == 3 || (digit_count == 1 && value == 0)) return false;
            range_int<0, 10> digit;
            if (!digit.try_set((range_int{byte} - range_int<'0', '0' + 1>{}).value()) ||
                !value.try_set((value.scaled_by<10>() + digit).value()) ||
                !digit_count.try_set((digit_count + kOne).value()))
                return false;
            pos = cursor + kOne;
        }
        if (digit_count == 0) return false;
        part.at(octets) = value.to<u8>();
        if (part != 3) {
            TextIndex delimiter;
            if (pos == text_length.value() || !delimiter.try_set(pos.value()) ||
                text.ptr[delimiter.index()] != '.')
                return false;
            pos = delimiter + kOne;
        } else if (pos != text_length.value()) {
            return false;
        }
    } while (part.try_set((part + kOne).value()));
    u32 result;
    result = 0;
    __builtin_memcpy(&result, octets, sizeof(result));
    output = result;
    return true;
}

// Strict IPv4 CIDR parsing (`a.b.c.d/prefix`), returning network-order IP and
// prefix length 0..32 without leading zeros on the prefix.
inline bool parse_ipv4_cidr(Str text, u32& out_ip_net, u8& out_prefix_len) {
    range_int<9, 19> length;
    if (!text.ptr || !length.try_set(text.len.value())) return false;
    using TextIndex = range_int<0, 18>;
    constexpr auto kOne = range_constant<1>();
    TextIndex slash;
    bool found_slash = false;
    range_int<0, 19> slash_search;
    while (slash_search < length.value()) {
        TextIndex cursor;
        if (!cursor.try_set(slash_search.value())) return false;
        if (text.ptr[cursor.index()] == '/') {
            if (found_slash) return false;
            slash = cursor;
            found_slash = true;
        }
        slash_search = cursor + kOne;
    }
    range_int<1, 18> prefix_start;
    if (!found_slash || slash == 0 || !prefix_start.try_set((slash + kOne).value()) ||
        prefix_start >= length.value())
        return false;
    if (!parse_ipv4_address({text.ptr, slash.value()}, out_ip_net)) return false;
    range_int<1, 3> prefix_len;
    if (!prefix_len.try_set((length - prefix_start).value())) return false;
    const char* p = text.ptr + prefix_start.index();
    if (prefix_len == 2 && p[0] == '0') return false;
    range_int<0, 100> prefix;
    range_int<0, 3> i;
    while (i < prefix_len.value()) {
        range_int<0, 2> cursor;
        if (!cursor.try_set(i.value())) return false;
        const u8 byte = byte_value(p[cursor.index()]);
        if (byte < '0' || byte > '9') return false;
        range_int<0, 10> digit;
        if (!digit.try_set((range_int{byte} - range_int<'0', '0' + 1>{}).value()) ||
            !prefix.try_set((prefix.scaled_by<10>() + digit).value()))
            return false;
        i = cursor + kOne;
    }
    if (prefix.value() > 32) return false;
    out_prefix_len = prefix.to<u8>();
    return true;
}

inline bool ipv4_in_cidr(u32 ip_net, Str cidr) {
    u32 net_ip_net = 0;
    u8 prefix = 0;
    if (!parse_ipv4_cidr(cidr, net_ip_net, prefix)) return false;
    if (prefix == 0) return true;
    const u32 ip_host = __builtin_bswap32(ip_net);
    const u32 net_host = __builtin_bswap32(net_ip_net);
    range_int<1, 33> bounded_prefix;
    if (!bounded_prefix.try_set(prefix)) return false;
    const auto shift = range_constant<32>() - bounded_prefix;
    constexpr decltype(net_ip_net) kOne = 1;
    decltype(net_ip_net) host_mask = 0;
    if (!try_difference(bit_mask_at<decltype(net_ip_net)>(shift), kOne, &host_mask)) return false;
    const auto mask = ~host_mask;
    return (ip_host & mask) == (net_host & mask);
}
}  // namespace rut
