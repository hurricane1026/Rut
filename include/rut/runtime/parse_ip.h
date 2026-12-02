#pragma once

#include "rut/common/types.h"

namespace rut {
// Strict, complete IPv4 dotted-decimal text -> the network-order IP carrier
// used by req.remoteAddr. No allocation, terminator or input padding needed.
// Reject leading-zero octets and leave output unchanged on failure.
inline bool parse_ipv4_address(Str text, u32& output) {
    if (!text.ptr || text.len.value() < 7 || text.len.value() > 15) return false;
    u8 octets[4];
    i64 pos = 0;
    for (u32 part = 0; part < 4; ++part) {
        const i64 kStart = pos;
        range_int<0, 256> value;
        while (pos < text.len.value() && text.ptr[pos] >= '0' && text.ptr[pos] <= '9') {
            if (pos - kStart == 3) return false;
            range_int<0, 10> digit;
            if (!digit.try_set(
                    (range_int{byte_value(text.ptr[pos++])} - range_int<'0', '0' + 1>{}).value()) ||
                !value.try_set((value.scaled_by<10>() + digit).value()))
                return false;
        }
        if (pos == kStart || (pos - kStart > 1 && text.ptr[kStart] == '0')) return false;
        octets[part] = value.to<u8>();
        if (part != 3) {
            if (pos == text.len.value() || text.ptr[pos] != '.') return false;
            ++pos;
        } else if (pos != text.len.value()) {
            return false;
        }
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
    u32 slash = 0xffffffffu;
    for (u32 i = 0; i < length.value(); ++i) {
        if (text.ptr[i] == '/') {
            if (slash != 0xffffffffu) return false;
            slash = i;
        }
    }
    if (slash == 0xffffffffu || slash == 0 || slash + 1 >= length.value()) return false;
    if (!parse_ipv4_address({text.ptr, slash}, out_ip_net)) return false;
    const u32 prefix_len =
        (length - range_int{slash} - range_int<1, 2>{}).max(range_int<0, 1>{}).to<u32>();
    if (prefix_len > 2) return false;
    const char* p = text.ptr + slash + 1;
    if (prefix_len == 2 && p[0] == '0') return false;
    range_int<0, 100> prefix;
    for (u32 i = 0; i < prefix_len; ++i) {
        if (p[i] < '0' || p[i] > '9') return false;
        range_int<0, 10> digit;
        if (!digit.try_set((range_int{byte_value(p[i])} - range_int<'0', '0' + 1>{}).value()) ||
            !prefix.try_set((prefix.scaled_by<10>() + digit).value()))
            return false;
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
    const u32 mask = 0xffffffffu << (32u - static_cast<u32>(prefix));
    return (ip_host & mask) == (net_host & mask);
}
}  // namespace rut
