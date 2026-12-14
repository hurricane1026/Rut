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
    range_int<0, INT64_MAX> i;
    while (i < lhs.len.value()) {
        if (route_host_lower(lhs.ptr[i.index()]) != route_host_lower(rhs.ptr[i.index()]))
            return false;
        const auto next_index = i + range_constant<1>();
        if (next_index.value() == lhs.len.value()) break;
        if (!i.try_set(next_index.value())) return false;
    }
    return true;
}
inline bool route_host_pattern_valid(Str host) {
    range_int<1, 254> host_length;
    if (!host.ptr || !host_length.try_set(host.len.value())) return false;
    if (host.ptr[0] == '[') {
        in6_addr address{};
        return route_host_ipv6(host, &address);
    }
    range_int<0, 254> begin;
    range_int<0, 254> end;
    if (!end.try_set(host_length.value())) return false;
    if (host_length.value() > 2 && host.ptr[0] == '*' && host.ptr[1] == '.') {
        if (!begin.try_set(2)) return false;
    } else if (host_length.value() > 2) {
        range_int<3, 254> suffix_length;
        if (!suffix_length.try_set(host_length.value())) return false;
        const auto kSuffixOffset = suffix_length - range_int<2, 3>{};
        if (Str{host.ptr + kSuffixOffset.index(), 2}.eq(lit_str(".*")) &&
            !end.try_set(kSuffixOffset.value()))
            return false;
    }
    range_int<0, 64> label;
    range_int<0, 254> i;
    if (!i.try_set(begin.value())) return false;
    while (i.value() < end.value()) {
        const char kByte = route_host_lower(host.ptr[i.index()]);
        if (kByte == '.') {
            range_int<1, 254> position;
            if (label == 0 || !position.try_set(i.value()) ||
                host.ptr[(position - range_int<1, 2>{}).index()] == '-')
                return false;
            label = range_constant<0>();
        } else {
            const auto next_label = label + range_constant<1>();
            if (!label.try_set(next_label.value())) return false;
            if (!((kByte >= 'a' && kByte <= 'z') || (kByte >= '0' && kByte <= '9') ||
                  kByte == '-') ||
                (label == 1 && kByte == '-'))
                return false;
        }
        if (!i.try_set((i + range_constant<1>()).value())) return false;
    }
    range_int<1, 254> end_position;
    return label != 0 && end_position.try_set(end.value()) &&
           host.ptr[(end_position - range_int<1, 2>{}).index()] != '-';
}
// Exact names outrank wildcards; longer wildcard fixed parts outrank shorter ones.
[[nodiscard]] inline i64 route_host_match_score(Str pattern, Str host) {
    range_int<1> pattern_length;
    if (!pattern_length.try_set(pattern.len.value()) || host.len.value() <= 0) return 0;
    const auto kFixedLength = pattern_length - range_int<1, 2>{};
    if (pattern.ptr[0] == '*') {
        Str suffix{pattern.ptr + 1, kFixedLength.value()};
        range_int<1> offset;
        if (host.len.value() > suffix.len.value() &&
            offset.try_set(host.len.value() - suffix.len.value()) &&
            route_host_equal({host.ptr + offset.index(), suffix.len.value()}, suffix))
            return kFixedLength.value();
        return 0;
    }
    if (pattern.ptr[kFixedLength.index()] == '*') {
        Str prefix{pattern.ptr, kFixedLength.value()};
        return host.len.value() > prefix.len.value() &&
                       route_host_equal({host.ptr, prefix.len.value()}, prefix)
                   ? kFixedLength.value()
                   : 0;
    }
    return route_host_equal(pattern, host) ? 512 : 0;
}
// HTTP authority -> lower-case routing name. Port is independently exposed by
// transport metadata. Reject ambiguous authority spellings before policy lookup.
inline bool route_host_from_authority(Str authority, char output[254], u16* length) {
    *length = 0;
    range_int<1, 261> authority_length;
    if (!authority.ptr || !authority_length.try_set(authority.len.value())) return false;
    const i64 kAuthorityLength = authority_length.value();
    using Port = range_int<0, 65536>;
    auto port_digit = [](Port* port, char byte) {
        range_int<'0', '9' + 1> digit;
        if (!digit.try_set(byte_value(byte))) return false;
        const auto kNext = port->scaled_by<10>() + (digit - range_int<'0', '0' + 1>{});
        return port->try_set(kNext.value());
    };
    if (authority.ptr[0] == '[') {
        range_int<0, 261> close;
        while (close.value() < kAuthorityLength && authority.ptr[close.index()] != ']') {
            if (!close.try_set((close + range_constant<1>()).value())) return false;
        }
        in6_addr address{};
        if (close.value() == kAuthorityLength) return false;
        const auto close_position = close;
        const auto kAfterClose = close_position + range_int<1, 2>{};
        if (!route_host_ipv6({authority.ptr, kAfterClose.value()}, &address)) return false;
        if (kAfterClose < kAuthorityLength) {
            const auto kPortStart = close_position + range_int<2, 3>{};
            if (authority.ptr[kAfterClose.index()] != ':' || kPortStart == kAuthorityLength)
                return false;
            Port port;
            range_int<0, 261> i;
            if (!i.try_set(kPortStart.value())) return false;
            while (i.value() < kAuthorityLength) {
                if (!port_digit(&port, authority.ptr[i.index()])) return false;
                if (!i.try_set((i + range_constant<1>()).value())) return false;
            }
        }
        output[0] = '[';
        if (!inet_ntop(AF_INET6, &address, output + 1, 252)) return false;
        range_int<1, 254> size;
        while (output[size.index()]) {
            if (!size.try_set((size + range_constant<1>()).value())) return false;
        }
        output[size.index()] = ']';
        if (!size.try_set((size + range_constant<1>()).value())) return false;
        output[size.index()] = '\0';
        return size.to(length);
    }
    range_int<0, 261> end;
    if (!end.try_set(kAuthorityLength)) return false;
    range_int<0, 261> i;
    while (i.value() < kAuthorityLength) {
        if (authority.ptr[i.index()] != ':') {
            if (!i.try_set((i + range_constant<1>()).value())) return false;
            continue;
        }
        end = i;
        Port port;
        const auto kPortStart = i + range_int<1, 2>{};
        if (kPortStart == kAuthorityLength) return false;
        range_int<0, 261> j;
        if (!j.try_set(kPortStart.value())) return false;
        while (j.value() < kAuthorityLength) {
            if (!port_digit(&port, authority.ptr[j.index()])) return false;
            if (!j.try_set((j + range_constant<1>()).value())) return false;
        }
        break;
    }
    if (end.value()) {
        range_int<1, 261> end_position;
        if (!end_position.try_set(end.value())) return false;
        const auto kLast = end_position - range_int<1, 2>{};
        if (authority.ptr[kLast.index()] == '.') end = kLast;
    }
    if (end == 0 || end > 253) return false;
    range_int<0, 254> output_index;
    while (output_index.value() < end.value()) {
        output[output_index.index()] = route_host_lower(authority.ptr[output_index.index()]);
        if (!output_index.try_set((output_index + range_constant<1>()).value())) return false;
    }
    output[end.index()] = '\0';
    if (!route_host_pattern_valid({output, end.value()})) {
        // A valid URI reg-name can be outside the DNS scope grammar. Retain
        // global-route eligibility; it must never be mistaken for a DNS scope.
        range_int<0, 254> i;
        while (i.value() < end.value()) {
            const char kByte = output[i.index()];
            if ((kByte >= 'a' && kByte <= 'z') || (kByte >= '0' && kByte <= '9') || kByte == '-' ||
                kByte == '.' || kByte == '_' || kByte == '~' || kByte == '!' || kByte == '$' ||
                kByte == '&' || kByte == '\'' || kByte == '(' || kByte == ')' || kByte == '+' ||
                kByte == ',' || kByte == ';' || kByte == '=') {
                if (!i.try_set((i + range_constant<1>()).value())) return false;
                continue;
            }
            const auto kPosition = i;
            const auto kSecond = kPosition + range_int<2, 3>{};
            if (kByte == '%' && kSecond < end.value()) {
                const auto hex = [](char byte) {
                    return (byte >= '0' && byte <= '9') || (byte >= 'a' && byte <= 'f');
                };
                if (hex(output[(kPosition + range_int<1, 2>{}).index()]) &&
                    hex(output[kSecond.index()])) {
                    if (!i.try_set(kSecond.value())) return false;
                    if (!i.try_set((i + range_constant<1>()).value())) return false;
                    continue;
                }
            }
            return false;
        }
    }
    range_int<0, 254> wildcard_index;
    while (wildcard_index.value() < end.value()) {
        if (output[wildcard_index.index()] == '*') return false;
        if (!wildcard_index.try_set((wildcard_index + range_constant<1>()).value())) return false;
    }
    return end.to(length);
}
}  // namespace rut
