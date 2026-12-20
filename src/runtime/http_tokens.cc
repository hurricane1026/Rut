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

[[nodiscard]] const char* skip_ows(const char* cursor, const char* end) {
    while (cursor != end && (*cursor == ' ' || *cursor == '\t')) ++cursor;
    return cursor;
}

bool parse_tokens(Str text, Tokens& tokens) {
    TokenPosition length;
    if (!length.try_set(text.len.value()) || (length != 0 && !text.ptr)) return false;
    if (length == 0) return true;
    const auto* end = text.ptr + length.index();
    const auto* cursor = skip_ows(text.ptr, end);
    while (cursor != end) {
        const auto* start = cursor;
        for (; cursor < end; ++cursor) {
            if (!is_http_tchar(byte_value(*cursor))) break;
        }
        range_int<0, kMaxHttpTokenListItems> slot;
        TokenPosition token_length;
        if (cursor == start || !slot.try_set(tokens.count.value()) ||
            !token_length.try_set(cursor - start))
            return false;
        slot.at(tokens.values) = {start, token_length};
        tokens.count = slot + range_constant<1>();
        cursor = skip_ows(cursor, end);
        if (cursor == end) return true;
        if (*cursor != ',') return false;
        cursor = skip_ows(cursor + 1, end);
        if (cursor == end) return false;
    }
    return true;
}

bool valid_origin(Str origin) {
    OriginPosition length;
    if (!origin.ptr || !length.try_set(origin.len.value()) || length == 0) return false;
    if (origin.eq(lit_str("null"))) return true;
    range_int<0, 9> start;
    if (length.value() > 7 && Str{origin.ptr, 7}.eq(lit_str("http://")))
        start = range_constant<7>();
    if (length.value() > 8 && Str{origin.ptr, 8}.eq(lit_str("https://")))
        start = range_constant<8>();
    if (start == 0) return false;
    const auto* host = origin.ptr + start.index();
    const auto* end = origin.ptr + length.index();
    const auto* cursor = host;
    if (*cursor == '[') {
        const auto* literal = cursor + 1;
        OriginPosition remaining;
        if (!remaining.try_set(end - literal)) return false;
        const auto* close =
            reinterpret_cast<const char*>(__builtin_memchr(literal, ']', remaining.to_u64()));
        range_int<1, INET6_ADDRSTRLEN> literal_length;
        if (!close || !literal_length.try_set(close - literal)) return false;
        for (auto* byte = literal; byte != close; ++byte) {
            const char c = *byte;
            const bool hex =
                (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
            if (!hex && c != ':' && c != '.') return false;
        }
        char address[INET6_ADDRSTRLEN]{};
        __builtin_memcpy(address, literal, literal_length.to_u64());
        in6_addr parsed{};
        if (inet_pton(AF_INET6, address, &parsed) != 1) return false;
        cursor = close + 1;
    } else {
        const auto* label_start = cursor;
        while (cursor != end && *cursor != ':') {
            const char c = *cursor;
            const u64 code = byte_value(c);
            const u8 folded = bounded_remainder<256>(code | 0x20u).to<u8>();
            if ((folded >= 'a' && folded <= 'z') || (c >= '0' && c <= '9')) {
                ++cursor;
                continue;
            }
            if (c == '.') {
                if (cursor == label_start || cursor[-1] == '-') return false;
                label_start = cursor + 1;
            } else if (c != '-' || cursor == label_start) {
                return false;
            }
            ++cursor;
        }
        if (cursor == label_start || cursor[-1] == '-') return false;
    }
    if (cursor == end) return true;
    if (*cursor != ':') return false;
    ++cursor;
    if (cursor == end) return false;
    range_int<0, 65536> port;
    for (; cursor != end; ++cursor) {
        range_int<'0', '9' + 1> digit;
        if (!digit.try_set(byte_value(*cursor)) ||
            !port.try_set((port.scaled_by<10>() + (digit - range_constant<'0'>())).value()))
            return false;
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
    const auto* end = allowed.ptr + length.index();
    const auto* cursor = allowed.ptr;
    range_int<0, 33> count;
    while (cursor != end) {
        const auto* start = skip_ows(cursor, end);
        TokenPosition remaining;
        if (!remaining.try_set(end - start)) return false;
        const auto* comma =
            reinterpret_cast<const char*>(__builtin_memchr(start, ',', remaining.to_u64()));
        auto* trimmed_end = comma ? comma : end;
        while (trimmed_end != start) {
            const char last = trimmed_end[-1];
            if (last != ' ' && last != '\t') break;
            --trimmed_end;
        }
        TokenPosition item_length;
        if (!item_length.try_set(trimmed_end - start)) return false;
        const Str item{start, item_length};
        if (!count.try_set((count + range_constant<1>()).value()) || !valid_origin(item))
            return false;
        found |= item.eq(origin);
        if (!comma) return found;
        cursor = comma + 1;
        if (cursor == end) return false;
    }
    return false;
}

}  // namespace rut
