#pragma once

#include "rut/common/range_int.h"
#include "rut/common/types.h"

#include <arpa/inet.h>

namespace rut {
inline char route_host_lower(char byte) {
    range_int<'A', 'Z' + 1> upper;
    if (!upper.try_set(u8(byte))) return byte;
    return char((upper + range_int<'a' - 'A', 'a' - 'A' + 1>{}).to<u8>());
}
inline bool route_host_ipv6(Str host, in6_addr* address) {
    range_int<4, 48> length;
    if (!host.ptr || !length.try_set(host.len.value()) || host.ptr[0] != '[' ||
        host.ptr[(length - range_int<1, 2>{}).index()] != ']')
        return false;
    char text[46];
    const auto kTextLength = length - range_int<2, 3>{};
    __builtin_memcpy(text, host.ptr + 1, kTextLength.to<u32>());
    text[kTextLength.index()] = '\0';
    return inet_pton(AF_INET6, text, address) == 1;
}
inline bool route_host_equal(Str lhs, Str rhs) {
    if (lhs.len.value() && rhs.len.value() && lhs.ptr[0] == '[' && rhs.ptr[0] == '[') {
        in6_addr left{}, right{};
        return route_host_ipv6(lhs, &left) && route_host_ipv6(rhs, &right) &&
               __builtin_memcmp(&left, &right, sizeof(left)) == 0;
    }
    if (lhs.len.value() != rhs.len.value()) return false;
    for (i64 i = 0; i < lhs.len.value(); i++)
        if (route_host_lower(lhs.ptr[i]) != route_host_lower(rhs.ptr[i])) return false;
    return true;
}
inline bool route_host_pattern_valid(Str host) {
    if (!host.ptr || host.len.value() <= 0 || host.len.value() > 253) return false;
    if (host.ptr[0] == '[') {
        in6_addr address{};
        return route_host_ipv6(host, &address);
    }
    i64 begin = 0;
    i64 end = host.len.value();
    if (host.len.value() > 2 && host.ptr[0] == '*' && host.ptr[1] == '.')
        begin = 2;
    else if (host.len.value() > 2) {
        range_int<3, 254> host_length;
        if (!host_length.try_set(host.len.value())) return false;
        const auto kSuffixOffset = host_length - range_int<2, 3>{};
        if (Str{host.ptr + kSuffixOffset.index(), 2}.eq(lit_str(".*")) && !kSuffixOffset.to(&end))
            return false;
    }
    i64 label = 0;
    for (i64 i = begin; i < end; i++) {
        const char kByte = route_host_lower(host.ptr[i]);
        if (kByte == '.') {
            range_int<1, 254> position;
            if (label == 0 || !position.try_set(i) ||
                host.ptr[(position - range_int<1, 2>{}).index()] == '-')
                return false;
            label = 0;
        } else {
            ++label;
            if (!((kByte >= 'a' && kByte <= 'z') || (kByte >= '0' && kByte <= '9') ||
                  kByte == '-') ||
                (label == 1 && kByte == '-') || label > 63)
                return false;
        }
    }
    range_int<1, 254> end_position;
    return label != 0 && end_position.try_set(end) &&
           host.ptr[(end_position - range_int<1, 2>{}).index()] != '-';
}
// Exact names outrank wildcards; longer wildcard fixed parts outrank shorter ones.
inline u32 route_host_match_score(Str pattern, Str host) {
    range_int<1, __int128_t{UINT32_MAX} + 1> pattern_length;
    if (!pattern_length.try_set(pattern.len.value()) || host.len.value() <= 0 ||
        host.len.value() > UINT32_MAX)
        return 0;
    const auto kFixedLength = pattern_length - range_int<1, 2>{};
    if (pattern.ptr[0] == '*') {
        Str suffix{pattern.ptr + 1, kFixedLength.to<i64>()};
        range_int<1, __int128_t{UINT32_MAX} + 1> offset;
        if (host.len.value() > suffix.len.value() &&
            offset.try_set(host.len.value() - suffix.len.value()) &&
            route_host_equal({host.ptr + offset.index(), suffix.len.value()}, suffix))
            return kFixedLength.to<u32>();
        return 0;
    }
    if (pattern.ptr[kFixedLength.index()] == '*') {
        Str prefix{pattern.ptr, kFixedLength.to<i64>()};
        return host.len.value() > prefix.len.value() &&
                       route_host_equal({host.ptr, prefix.len.value()}, prefix)
                   ? kFixedLength.to<u32>()
                   : 0;
    }
    return route_host_equal(pattern, host) ? 512 : 0;
}
// HTTP authority -> lower-case routing name. Port is independently exposed by
// transport metadata. Reject ambiguous authority spellings before policy lookup.
inline bool route_host_from_authority(Str authority, char output[254], u16* length) {
    *length = 0;
    if (!authority.ptr || authority.len.value() <= 0 || authority.len.value() > 260) return false;
    auto port_digit = [](u32* port, char byte) {
        range_int<0, 6554> prefix;
        range_int<'0', '9' + 1> digit;
        if (!prefix.try_set(*port) || !digit.try_set(u8(byte))) return false;
        const auto kNext = prefix.scaled_by<10>() + (digit - range_int<'0', '0' + 1>{});
        *port = kNext.to<u32>();
        return true;
    };
    if (authority.ptr[0] == '[') {
        i64 close = 0;
        while (close < authority.len.value() && authority.ptr[close] != ']') close++;
        in6_addr address{};
        range_int<0, 261> close_position;
        if (close == authority.len.value() || !close_position.try_set(close)) return false;
        const auto kAfterClose = close_position + range_int<1, 2>{};
        if (!route_host_ipv6({authority.ptr, kAfterClose.value()}, &address)) return false;
        if (kAfterClose < authority.len.value()) {
            const auto kPortStart = close_position + range_int<2, 3>{};
            if (authority.ptr[kAfterClose.index()] != ':' || kPortStart == authority.len.value())
                return false;
            u32 port = 0;
            for (i64 i = kPortStart.value(); i < authority.len.value(); i++)
                if (!port_digit(&port, authority.ptr[i])) return false;
            if (port > 65535) return false;
        }
        output[0] = '[';
        if (!inet_ntop(AF_INET6, &address, output + 1, 252)) return false;
        i64 size = 1;
        while (output[size]) size++;
        output[size++] = ']';
        output[size] = '\0';
        return range_int{size}.to(length);
    }
    i64 end = authority.len.value();
    for (i64 i = 0; i < authority.len.value(); i++) {
        if (authority.ptr[i] != ':') continue;
        end = i;
        u32 port = 0;
        range_int<0, 261> position;
        if (!position.try_set(i)) return false;
        const auto kPortStart = position + range_int<1, 2>{};
        if (kPortStart == authority.len.value()) return false;
        for (i64 j = kPortStart.value(); j < authority.len.value(); j++)
            if (!port_digit(&port, authority.ptr[j])) return false;
        if (port > 65535) return false;
        break;
    }
    if (end) {
        range_int<1, 261> end_position;
        if (!end_position.try_set(end)) return false;
        const auto kLast = end_position - range_int<1, 2>{};
        if (authority.ptr[kLast.index()] == '.') end = kLast.value();
    }
    if (end == 0 || end > 253) return false;
    for (i64 i = 0; i < end; i++) output[i] = route_host_lower(authority.ptr[i]);
    output[end] = '\0';
    if (!route_host_pattern_valid({output, end})) {
        // A valid URI reg-name can be outside the DNS scope grammar. Retain
        // global-route eligibility; it must never be mistaken for a DNS scope.
        for (i64 i = 0; i < end; i++) {
            const char kByte = output[i];
            if ((kByte >= 'a' && kByte <= 'z') || (kByte >= '0' && kByte <= '9') || kByte == '-' ||
                kByte == '.' || kByte == '_' || kByte == '~' || kByte == '!' || kByte == '$' ||
                kByte == '&' || kByte == '\'' || kByte == '(' || kByte == ')' || kByte == '+' ||
                kByte == ',' || kByte == ';' || kByte == '=')
                continue;
            range_int<0, 254> kPosition;
            if (!kPosition.try_set(i)) return false;
            const auto kSecond = kPosition + range_int<2, 3>{};
            if (kByte == '%' && kSecond < end) {
                const auto hex = [](char byte) {
                    return (byte >= '0' && byte <= '9') || (byte >= 'a' && byte <= 'f');
                };
                if (hex(output[(kPosition + range_int<1, 2>{}).index()]) &&
                    hex(output[kSecond.index()])) {
                    if (!kSecond.to(&i)) return false;
                    continue;
                }
            }
            return false;
        }
    }
    for (i64 i = 0; i < end; i++)
        if (output[i] == '*') return false;
    return range_int{end}.to(length);
}
}  // namespace rut
