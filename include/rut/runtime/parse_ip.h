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
    u8 octets[4];
    range_int<0, 16> pos;
    range_int<0, 5> part;
    while (part.value() < 4) {
        const auto kStart = pos;
        range_int<0, 4> digit_count;
        range_int<0, 256> value;
        while (pos.value() < text_length.value() && text.ptr[pos.index()] >= '0' &&
               text.ptr[pos.index()] <= '9') {
            if (digit_count == 3) return false;
            range_int<0, 10> digit;
            if (!digit.try_set(
                    (range_int{byte_value(text.ptr[pos.index()])} - range_int<'0', '0' + 1>{})
                        .value()) ||
                !value.try_set((value.scaled_by<10>() + digit).value()))
                return false;
            if (!digit_count.try_set((digit_count + range_constant<1>()).value()) ||
                !pos.try_set((pos + range_constant<1>()).value()))
                return false;
        }
        if (digit_count == 0 || (digit_count > 1 && text.ptr[kStart.index()] == '0')) return false;
        octets[part.index()] = value.to<u8>();
        if (part.value() != 3) {
            if (pos.value() == text_length.value() || text.ptr[pos.index()] != '.') return false;
            if (!pos.try_set((pos + range_constant<1>()).value())) return false;
        } else if (pos.value() != text_length.value()) {
            return false;
        }
        if (!part.try_set((part + range_constant<1>()).value())) return false;
    }
    u32 result;
    __builtin_memcpy(&result, octets, sizeof(result));
    output = result;
    return true;
}

// Strict IPv4 CIDR parsing (`a.b.c.d/prefix`), returning network-order IP and
// prefix length 0..32 without leading zeros on the prefix.
inline bool parse_ipv4_cidr(Str text, u32& out_ip_net, u8& out_prefix_len) {
    range_int<9, 19> length;
    if (!text.ptr || !length.try_set(text.len.value())) return false;
    range_int<0, 19> slash;
    bool found_slash = false;
    range_int<0, 19> slash_search;
    while (slash_search.value() < length.value()) {
        if (text.ptr[slash_search.index()] == '/') {
            if (found_slash) return false;
            slash = slash_search;
            found_slash = true;
        }
        if (!slash_search.try_set((slash_search + range_constant<1>()).value())) return false;
    }
    range_int<1, 19> prefix_start;
    if (!found_slash || slash == 0 ||
        !prefix_start.try_set((slash + range_constant<1>()).value()) ||
        prefix_start >= length.value())
        return false;
    if (!parse_ipv4_address({text.ptr, slash.value()}, out_ip_net)) return false;
    range_int<1, 3> prefix_len;
    if (!prefix_len.try_set((length - prefix_start).value())) return false;
    const char* p = text.ptr + prefix_start.index();
    if (prefix_len == 2 && p[0] == '0') return false;
    range_int<0, 100> prefix;
    range_int<0, 3> i;
    while (i.value() < prefix_len.value()) {
        if (p[i.index()] < '0' || p[i.index()] > '9') return false;
        range_int<0, 10> digit;
        if (!digit.try_set(
                (range_int{byte_value(p[i.index()])} - range_int<'0', '0' + 1>{}).value()) ||
            !prefix.try_set((prefix.scaled_by<10>() + digit).value()))
            return false;
        if (!i.try_set((i + range_constant<1>()).value())) return false;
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
    const u32 mask = 0xffffffffu << shift.to<u32>();
    return (ip_host & mask) == (net_host & mask);
}
}  // namespace rut
