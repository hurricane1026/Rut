#include "rut/runtime/http_tokens.h"

#include "rut/common/http_header_validation.h"
#include "rut/common/range_int.h"
#include "rut/common/types.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>

namespace rut {
namespace {

using TokenPosition = range_int<0, __int128_t{kMaxHttpTokenListBytes} + 1>;
using OriginPosition = range_int<0, 2049>;
struct Tokens {
    Str values[kMaxHttpTokenListItems];
    range_int<0, __int128_t{kMaxHttpTokenListItems} + 1> count;
};
bool parse_tokens(Str text, Tokens& tokens) {
    TokenPosition length;
    if (!length.try_set(text.len.value()) || (length != 0 && !text.ptr)) return false;
    TokenPosition offset;
    while (offset < length.value() &&
           (text.ptr[offset.index()] == ' ' || text.ptr[offset.index()] == '\t')) {
        if (!offset.try_set_at_most(offset + range_constant<1>(), length)) return false;
    }
    if (offset == length.value()) return true;
    while (offset < length.value()) {
        const auto start = offset;
        while (offset < length.value() && is_http_tchar(byte_value(text.ptr[offset.index()]))) {
            if (!offset.try_set_at_most(offset + range_constant<1>(), length)) return false;
        }
        range_int<0, kMaxHttpTokenListItems> slot;
        if (offset == start.value() || !slot.try_set(tokens.count.value())) return false;
        slot.at(tokens.values) = text.slice(start.value(), offset.value());
        tokens.count = slot + range_constant<1>();
        while (offset < length.value() &&
               (text.ptr[offset.index()] == ' ' || text.ptr[offset.index()] == '\t')) {
            if (!offset.try_set_at_most(offset + range_constant<1>(), length)) return false;
        }
        if (offset == length.value()) return true;
        const char delimiter = text.ptr[offset.index()];
        if (!offset.try_set_at_most(offset + range_constant<1>(), length) || delimiter != ',')
            return false;
        while (offset < length.value() &&
               (text.ptr[offset.index()] == ' ' || text.ptr[offset.index()] == '\t')) {
            if (!offset.try_set_at_most(offset + range_constant<1>(), length)) return false;
        }
        if (offset == length.value()) return false;
    }
    return true;
}

bool valid_origin(Str origin) {
    OriginPosition length;
    if (!origin.ptr || !length.try_set(origin.len.value()) || length == 0) return false;
    if (origin.eq(lit_str("null"))) return true;
    OriginPosition start;
    if (length.value() > 7 && Str{origin.ptr, 7}.eq(lit_str("http://")))
        start = range_constant<7>();
    if (length.value() > 8 && Str{origin.ptr, 8}.eq(lit_str("https://")))
        start = range_constant<8>();
    if (start == 0) return false;
    auto end = start;
    if (origin.ptr[start.index()] == '[') {
        while (end < length.value() && origin.ptr[end.index()] != ']') {
            if (!end.try_set_at_most(end + range_constant<1>(), length)) return false;
        }
        if (end == length.value()) return false;
        if (!start.try_set_at_most(start + range_constant<1>(), length)) return false;
        const Str literal = origin.slice(start.value(), end.value());
        if (literal.empty() || literal.len.value() >= INET6_ADDRSTRLEN) return false;
        range_int<0, INET6_ADDRSTRLEN> index;
        while (index < literal.len.value()) {
            const char kC = literal.ptr[index.index()];
            const bool kHex =
                (kC >= '0' && kC <= '9') || (kC >= 'a' && kC <= 'f') || (kC >= 'A' && kC <= 'F');
            if (!kHex && kC != ':' && kC != '.') return false;
            if (!index.try_set((index + range_constant<1>()).value())) return false;
        }
        char address[INET6_ADDRSTRLEN]{};
        __builtin_memcpy(address, literal.ptr, literal.len.to_u64());
        in6_addr parsed{};
        if (inet_pton(AF_INET6, address, &parsed) != 1) return false;
        if (!end.try_set_at_most(end + range_constant<1>(), length)) return false;
    } else {
        auto label_start = start;
        while (end < length.value() && origin.ptr[end.index()] != ':') {
            const char kC = origin.ptr[end.index()];
            if (kC == '.') {
                range_int<1, 2049> position;
                if (end == label_start.value() || !position.try_set(end.value()) ||
                    origin.ptr[(position - range_constant<1>()).index()] == '-')
                    return false;
                if (!label_start.try_set_at_most(end + range_constant<1>(), length)) return false;
            } else {
                const bool kAlnum = (kC >= 'a' && kC <= 'z') || (kC >= 'A' && kC <= 'Z') ||
                                    (kC >= '0' && kC <= '9');
                if (!kAlnum && (kC != '-' || end == label_start.value())) return false;
            }
            if (!end.try_set_at_most(end + range_constant<1>(), length)) return false;
        }
        if (end == start.value() || end == label_start.value()) return false;
        range_int<1, 2049> position;
        if (!position.try_set(end.value()) ||
            origin.ptr[(position - range_constant<1>()).index()] == '-')
            return false;
    }
    if (end == length.value()) return true;
    if (origin.ptr[end.index()] != ':') return false;
    if (!end.try_set_at_most(end + range_constant<1>(), length) || end == length.value())
        return false;
    range_int<0, 65536> port;
    while (end < length.value()) {
        using Digit = range_int<0, 10>;
        Digit digit;
        const auto byte = range_int{byte_value(origin.ptr[end.index()])};
        if (!digit.try_set((byte - range_constant<'0'>()).value()) ||
            !port.try_set((port.scaled_by<10>() + digit).value()))
            return false;
        if (!end.try_set_at_most(end + range_constant<1>(), length)) return false;
    }
    return true;
}

}  // namespace

bool http_token_list_allows(Str allowed, Str requested, bool case_sensitive) {
    Tokens allow{}, request{};
    if (!parse_tokens(allowed, allow) || !parse_tokens(requested, request)) return false;
    range_int<0, kMaxHttpTokenListItems> index;
    while (index < request.count.value()) {
        bool found = false;
        range_int<0, kMaxHttpTokenListItems> candidate;
        while (candidate < allow.count.value()) {
            const Str kA = candidate.at(allow.values);
            const Str kB = index.at(request.values);
            found |= case_sensitive
                         ? kA.eq(kB)
                         : http_header_name_eq_ci(kA.ptr, kA.len.value(), kB.ptr, kB.len.value());
            if (found) break;
            if (!candidate.try_set((candidate + range_constant<1>()).value())) break;
        }
        if (!found) return false;
        if (!index.try_set((index + range_constant<1>()).value())) break;
    }
    return true;
}

bool http_origin_list_allows(Str allowed, Str origin, bool credentials) {
    TokenPosition length;
    if (!allowed.ptr || !length.try_set(allowed.len.value()) || length == 0 ||
        (origin.len.value() && !origin.ptr))
        return false;
    if (origin.len.value() && !valid_origin(origin)) return false;
    if (allowed.eq(lit_str("*"))) return !credentials;
    bool found = origin.len.value() == 0;
    TokenPosition offset;
    range_int<0, 33> count;
    while (offset < length.value()) {
        while (offset < length.value() &&
               (allowed.ptr[offset.index()] == ' ' || allowed.ptr[offset.index()] == '\t')) {
            if (!offset.try_set_at_most(offset + range_constant<1>(), length)) return false;
        }
        const auto start = offset;
        const auto remaining = (length - offset).max(range_constant<0>());
        const auto* comma = reinterpret_cast<const char*>(
            __builtin_memchr(allowed.ptr + offset.index(), ',', remaining.to_u64()));
        if (comma) {
            if (!offset.try_set(comma - allowed.ptr)) return false;
        } else {
            offset = length;
        }
        auto end = offset;
        while (end > start.value()) {
            const auto previous = end.max(range_constant<1>()) - range_constant<1>();
            const char last = allowed.ptr[previous.index()];
            if (last != ' ' && last != '\t') break;
            end = previous;
        }
        const Str kItem = allowed.slice(start.value(), end.value());
        if (!count.try_set((count + range_constant<1>()).value()) || !valid_origin(kItem))
            return false;
        found |= kItem.eq(origin);
        if (offset == length.value()) return found;
        if (!offset.try_set_at_most(offset + range_constant<1>(), length) ||
            offset == length.value())
            return false;
    }
    return false;
}

}  // namespace rut
