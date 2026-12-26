#include "rut/runtime/ws_handshake.h"

#include "rut/common/checked_arithmetic.h"
#include "rut/common/http_header_validation.h"
#include "rut/common/range_int.h"
#include "rut/common/types.h"
#include "rut/runtime/crypto_c.h"
#include "rut/runtime/http_parser.h"
#include "rut/runtime/slice_pool.h"
#include "rut/runtime/ws_extensions.h"
#include "safecpp/checked_index_range.h"

#include <openssl/rand.h>

namespace rut {
namespace {

constexpr auto kAcceptLength =
    range_int<kWsHandshakeAcceptLength, __int128_t{kWsHandshakeAcceptLength} + 1>{};
constexpr auto kAcceptCapacity = kAcceptLength + range_int<1, 2>{};

[[nodiscard]] bool name_is(Str name, const char* value, i64 length) {
    return name.len.value() == length &&
           http_header_name_eq_ci(name.ptr, name.len.value(), value, length);
}

Str trim_ows(Str value) {
    if (value.ptr == nullptr) return value;
    StrLength start;
    auto end = value.len;
    const auto* first = value.ptr;
    const auto* limit = first + end.index();
    while (first != limit && (*first == ' ' || *first == '\t')) ++first;
    if (!start.try_set(first - value.ptr)) return {};
    while (end > start.value()) {
        const auto previous = end.max(range_constant<1>()) - range_constant<1>();
        const char last = value.ptr[previous.index()];
        if (last != ' ' && last != '\t') break;
        end = previous;
    }
    return value.slice(start.value(), end.value());
}

int base64_value(char value) {
    if (value >= 'A' && value <= 'Z') return (range_int{value} - range_constant<'A'>()).to<int>();
    if (value >= 'a' && value <= 'z')
        return (range_int{value} - range_constant<'a'>() + range_constant<26>()).to<int>();
    if (value >= '0' && value <= '9')
        return (range_int{value} - range_constant<'0'>() + range_constant<52>()).to<int>();
    if (value == '+') return 62;
    if (value == '/') return 63;
    return -1;
}

bool key_is_canonical(Str key) {
    if (key.ptr == nullptr || key.len.value() != 24 || key.ptr[22] != '=' || key.ptr[23] != '=')
        return false;
    for (const auto i : ::safecpp::checked_index_range<22>::constant<22>())
        if (base64_value(key.ptr[i.index()]) < 0) return false;
    range_int<0, 64> last_digit;
    return last_digit.try_set(base64_value(key.ptr[21])) && (last_digit.to_u64() & 0x0fu) == 0;
}

bool tchar(u8 c) {
    if ((c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')) return true;
    switch (c) {
        case '!':
        case '#':
        case '$':
        case '%':
        case '&':
        case '\'':
        case '*':
        case '+':
        case '-':
        case '.':
        case '^':
        case '_':
        case '`':
        case '|':
        case '~':
            return true;
        default:
            return false;
    }
}

bool protocol_token_valid(Str token) {
    if (token.ptr == nullptr || token.len.value() == 0) return false;
    for (::safecpp::range_int<0> i; i < token.len.value(); ++i)
        if (!tchar(byte_value(token.ptr[i.index()]))) return false;
    return true;
}

// Preserve empty items, including a final comma, for the caller to validate.
struct CommaItems {
    Str value;
    StrLength start{};
    StrLength end{};

    [[nodiscard]] Str item() {
        end = start;
        while (end < value.len.value()) {
            range_int<0, INT64_MAX> index;
            if (!index.try_set(end.value())) return {};
            if (value.ptr[index.index()] == ',') break;
            end = index + range_constant<1>();
        }
        return trim_ows(value.slice(start.value(), end.value()));
    }

    [[nodiscard]] bool advance() {
        range_int<0, INT64_MAX> comma;
        if (end == value.len.value() || !comma.try_set(end.value())) return false;
        start = comma + range_constant<1>();
        return true;
    }
};

[[nodiscard]] bool token_was_offered_before(const ParsedRequest& request,
                                            i64 current_header,
                                            i64 current_start,
                                            Str candidate) {
    range_int<0, kMaxHeaders> i;
    do {
        if (i > current_header) break;
        const Header& header = i.at(request.headers);
        if (!name_is(header.name, "sec-websocket-protocol", 22)) continue;
        CommaItems items{header.value};
        do {
            if (i == current_header && items.start >= current_start) return false;
            const Str kPrevious = items.item();
            if (kPrevious.len.value() == candidate.len.value() &&
                __builtin_memcmp(kPrevious.ptr, candidate.ptr, candidate.len.to_u64()) == 0)
                return true;
        } while (items.advance());
    } while (i.try_set((i + range_constant<1>()).value()));
    return false;
}

[[nodiscard]] bool request_protocols_valid(const ParsedRequest& request, i64* out_canonical_len) {
    i64 canonical_len = 0;
    for (::safecpp::range_int<0> i; i < range_int{request.header_count}.value(); ++i) {
        const Header& header = request.headers[i.index()];
        if (!name_is(header.name, "sec-websocket-protocol", 22)) continue;
        CommaItems items{header.value};
        do {
            const Str kToken = items.item();
            if (!protocol_token_valid(kToken) ||
                token_was_offered_before(request, i.value(), items.start.value(), kToken))
                return false;
            const i64 separator = canonical_len == 0 ? 0 : 1;
            i64 with_separator = 0;
            if (add_overflow(canonical_len, separator, &with_separator) ||
                add_overflow(with_separator, kToken.len.value(), &canonical_len))
                return false;
        } while (items.advance());
    }
    if (out_canonical_len != nullptr) *out_canonical_len = canonical_len;
    return true;
}

[[nodiscard]] bool offered_protocol_exists(const u8* storage, i64 offers_len, Str candidate) {
    using Offset = range_int<0, __int128_t{UINT32_MAX} + 1>;
    Offset length;
    if (!length.try_set(offers_len) || length == 0) return false;
    auto* token = storage + kAcceptLength.index();
    const auto* limit = token + length.index();
    while (token != limit) {
        range_int<1, __int128_t{UINT32_MAX} + 1> remaining;
        if (!remaining.try_set(limit - token)) return false;
        const auto* comma =
            reinterpret_cast<const u8*>(__builtin_memchr(token, ',', remaining.to_u64()));
        const auto* stop = comma ? comma : limit;
        if (stop - token == candidate.len.value() &&
            __builtin_memcmp(token, candidate.ptr, candidate.len.to_u64()) == 0)
            return true;
        if (!comma) break;
        token = comma;
        ++token;
    }
    return false;
}
[[nodiscard]] bool append_request_protocols(const ParsedRequest& request,
                                            u8* storage,
                                            i64 storage_capacity,
                                            i64* out_offers_len) {
    if (storage_capacity < kAcceptLength.value()) return false;
    i64 capacity;
    if (sub_overflow(storage_capacity, kAcceptLength.value(), &capacity)) return false;
    u8* const offers = storage + kAcceptLength.index();
    i64 cursor = 0;
    for (::safecpp::range_int<0> i; i < range_int{request.header_count}.value(); ++i) {
        const Header& header = request.headers[i.index()];
        if (!name_is(header.name, "sec-websocket-protocol", 22)) continue;
        const Str kValue = header.value;
        CommaItems items{kValue};
        do {
            const Str kToken = items.item();
            if (!protocol_token_valid(kToken)) return false;
            const bool needs_separator = cursor != 0;
            i64 token_start = 0;
            i64 next = 0;
            if (add_overflow(cursor, needs_separator ? 1 : 0, &token_start) ||
                add_overflow(token_start, kToken.len.value(), &next) || next > capacity)
                return false;
            if (needs_separator) offers[cursor] = ',';
            __builtin_memcpy(offers + token_start, kToken.ptr, kToken.len.to_u64());
            cursor = next;
        } while (items.advance());
    }
    *out_offers_len = cursor;
    return true;
}

[[nodiscard]] bool encode_accept(Str key, u8* out, i64 out_capacity) {
    static constexpr char kGuid[] = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    u32 key_input_len = 0;
    if (!range_int(key.len.value()).to(&key_input_len)) return false;
    const rut_crypto_span_v1 kParts[] = {{reinterpret_cast<const u8*>(key.ptr), key_input_len},
                                         {reinterpret_cast<const u8*>(kGuid), sizeof(kGuid) - 1}};
    u8 digest[20];
    u32 digest_len = 0;
    u32 encoded_len = 0;
    return rut_crypto_digest_parts_v1(
               RUT_CRYPTO_SHA1_V1, kParts, 2, nullptr, 0, 0, digest, sizeof(digest), &digest_len) &&
           digest_len == sizeof(digest) && out_capacity >= kAcceptCapacity.value() &&
           rut_crypto_base64_encode_v1(digest,
                                       sizeof(digest),
                                       out,
                                       kAcceptCapacity.to<rut_crypto_size_v1>(),
                                       &encoded_len) &&
           encoded_len == kWsHandshakeAcceptLength;
}

bool connection_value_is_valid(Str value, bool* has_upgrade) {
    CommaItems items{value};
    do {
        const Str kItem = items.item();
        if (!protocol_token_valid(kItem)) return false;
        if (kItem.len.value() == 7 &&
            http_header_name_eq_ci(kItem.ptr, kItem.len.value(), "upgrade", 7))
            *has_upgrade = true;
    } while (items.advance());
    return true;
}

bool upgrade_protocol_valid(Str protocol, bool* is_websocket) {
    i64 slash = protocol.len.value();
    for (::safecpp::range_int<0> i; i < protocol.len.value(); ++i) {
        if (protocol.ptr[i.index()] != '/') continue;
        if (slash != protocol.len.value()) return false;
        slash = i.value();
    }
    const Str kName = protocol.slice(0, slash);
    if (!protocol_token_valid(kName)) return false;
    if (slash != protocol.len.value()) {
        range_int<0, INT64_MAX> separator;
        if (!separator.try_set(slash)) return false;
        const Str kVersion =
            protocol.slice((separator + range_constant<1>()).value(), protocol.len.value());
        if (!protocol_token_valid(kVersion)) return false;
    } else if (kName.len.value() == 9 &&
               http_header_name_eq_ci(kName.ptr, kName.len.value(), "websocket", 9)) {
        *is_websocket = true;
    }
    return true;
}

bool request_upgrade_value_is_valid(Str value, bool* offers_websocket) {
    CommaItems items{value};
    do {
        const Str kItem = items.item();
        if (!upgrade_protocol_valid(kItem, offers_websocket)) return false;
    } while (items.advance());
    return true;
}

}  // namespace

bool ws_protocol_list_contains(Str value, Str protocol) {
    if (protocol.empty()) return false;
    CommaItems items{value};
    do {
        if (items.item().eq(protocol)) return true;
    } while (items.advance());
    return false;
}

bool ws_connection_list_contains(Str value, Str name) {
    if (name.empty()) return false;
    CommaItems items{value};
    do {
        const auto token = items.item();
        if (http_header_name_eq_ci(name.ptr, name.len.value(), token.ptr, token.len.value()))
            return true;
    } while (items.advance());
    return false;
}

[[nodiscard]] WsHandshakeRequestResult ws_prepare_h2_handshake(const ParsedRequest& request,
                                                               u8* storage,
                                                               i64 capacity,
                                                               i64* offers_len) {
    if (!offers_len || capacity < 0 || (storage && capacity < kAcceptCapacity.value()))
        return WsHandshakeRequestResult::BadRequest;
    *offers_len = 0;
    if (request.header_count > kMaxHeaders) return WsHandshakeRequestResult::BadRequest;
    bool version_seen = false;
    bool host_seen = false;
    Str version{};
    for (::safecpp::range_int<0> i; i < range_int{request.header_count}.value(); ++i) {
        const auto& h = request.headers[i.index()];
        if (name_is(h.name, "sec-websocket-version", 21)) {
            if (version_seen) return WsHandshakeRequestResult::BadRequest;
            version_seen = true;
            version = trim_ows(h.value);
        }
        if (name_is(h.name, "host", 4)) {
            if (host_seen) return WsHandshakeRequestResult::BadRequest;
            host_seen = true;
            if (!trim_ows(h.value).len.value()) return WsHandshakeRequestResult::BadRequest;
        }
    }
    if (!host_seen || !version_seen || !request_protocols_valid(request, offers_len) ||
        version.len.value() == 0 || version.len.value() > 3 ||
        (version.len.value() > 1 && version.ptr[0] == '0'))
        return WsHandshakeRequestResult::BadRequest;
    range_int<0, 1000> number;
    for (::safecpp::range_int<0> i; i < version.len.value(); ++i) {
        if (version.ptr[i.index()] < '0' || version.ptr[i.index()] > '9')
            return WsHandshakeRequestResult::BadRequest;
        range_int<0, 10> digit;
        if (!digit.try_set(
                (range_int{byte_value(version.ptr[i.index()])} - range_int<'0', '0' + 1>{})
                    .value()) ||
            !number.try_set((number.scaled_by<10>() + digit).value()))
            return WsHandshakeRequestResult::BadRequest;
    }
    if (number.value() > 255) return WsHandshakeRequestResult::BadRequest;
    if (number.value() != 13) return WsHandshakeRequestResult::VersionRequired;
    if (storage && !append_request_protocols(request, storage, capacity, offers_len))
        return WsHandshakeRequestResult::InternalError;
    return WsHandshakeRequestResult::Ready;
}

[[nodiscard]] bool ws_h2_response_matches(const Header* headers,
                                          i64 count,
                                          const u8* storage,
                                          i64 offers_len) {
    range_int<0, __int128_t{UINT32_MAX} + 1> bounded_count, bounded_offers;
    if (!storage || !bounded_count.try_set(count) || !bounded_offers.try_set(offers_len) ||
        (count != 0 && !headers))
        return false;
    bool selected = false;
    for (::safecpp::range_int<0> i; i < count; ++i) {
        const auto& h = headers[i.index()];
        if (name_is(h.name, "sec-websocket-accept", 20) ||
            name_is(h.name, "sec-websocket-key", 17) || name_is(h.name, "content-length", 14))
            return false;
        if (!name_is(h.name, "sec-websocket-protocol", 22)) continue;
        const Str kToken = trim_ows(h.value);
        if (selected || !ws_valid_subprotocol(kToken) ||
            !offered_protocol_exists(storage, offers_len, kToken))
            return false;
        selected = true;
    }
    return true;
}

[[nodiscard]] WsHandshakeRequestResult ws_prepare_handshake(
    const u8* request,
    i64 header_len,
    u8* storage,
    i64 storage_capacity,
    i64* out_offers_len,
    Str required_subprotocol,
    WsDeflateAgreement* downstream_deflate) {
    if (downstream_deflate) *downstream_deflate = {};
    if (request == nullptr || header_len <= 0 ||
        header_len > range_constant<SlicePool::kSliceSize>().value() || storage_capacity < 0 ||
        out_offers_len == nullptr ||
        (storage != nullptr && storage_capacity < kAcceptCapacity.value()))
        return WsHandshakeRequestResult::BadRequest;
    *out_offers_len = 0;
    HttpParser parser{};
    ParsedRequest parsed{};
    parser.reset();
    if (parser.parse(request, header_len, &parsed) != ParseStatus::Complete ||
        range_int{parser.header_end}.value() != header_len || parsed.method != HttpMethod::GET ||
        parsed.version != HttpVersion::Http11 || parsed.path.ptr == nullptr ||
        parsed.path.len.value() == 0 || parsed.path.ptr[0] != '/' || !parsed.upgrade ||
        !parsed.has_upgrade_header || !parsed.upgrade_is_websocket || parsed.chunked ||
        parsed.transfer_encoding != RequestTransferEncoding::None ||
        parsed.content_length_count > 1 ||
        (parsed.has_content_length && parsed.content_length != 0))
        return WsHandshakeRequestResult::BadRequest;

    bool host_seen = false;
    bool connection_upgrade = false;
    bool upgrade_websocket = false;
    bool key_seen = false;
    bool version_seen = false;
    Str key{};
    Str version{};
    for (::safecpp::range_int<0> i; i < range_int{parsed.header_count}.value(); ++i) {
        const Header& header = parsed.headers[i.index()];
        if (name_is(header.name, "host", 4)) {
            if (host_seen || trim_ows(header.value).len.value() == 0)
                return WsHandshakeRequestResult::BadRequest;
            host_seen = true;
        } else if (name_is(header.name, "upgrade", 7)) {
            if (!request_upgrade_value_is_valid(header.value, &upgrade_websocket))
                return WsHandshakeRequestResult::BadRequest;
        } else if (name_is(header.name, "sec-websocket-key", 17)) {
            if (key_seen) return WsHandshakeRequestResult::BadRequest;
            key_seen = true;
            key = trim_ows(header.value);
        } else if (name_is(header.name, "sec-websocket-version", 21)) {
            if (version_seen) return WsHandshakeRequestResult::BadRequest;
            version_seen = true;
            version = trim_ows(header.value);
        } else if (name_is(header.name, "connection", 10)) {
            if (!connection_value_is_valid(header.value, &connection_upgrade))
                return WsHandshakeRequestResult::BadRequest;
        } else if (name_is(header.name, "expect", 6) || name_is(header.name, "te", 2) ||
                   name_is(header.name, "transfer-encoding", 17)) {
            return WsHandshakeRequestResult::BadRequest;
        }
    }
    if (!host_seen || !upgrade_websocket || !connection_upgrade || !key_seen || !version_seen ||
        !key_is_canonical(key) || !request_protocols_valid(parsed, out_offers_len))
        return WsHandshakeRequestResult::BadRequest;
    if (version.len.value() == 0 || version.len.value() > 3 ||
        (version.len.value() > 1 && version.ptr[0] == '0'))
        return WsHandshakeRequestResult::BadRequest;
    range_int<0, 1000> version_number;
    for (::safecpp::range_int<0> i; i < version.len.value(); ++i) {
        if (version.ptr[i.index()] < '0' || version.ptr[i.index()] > '9')
            return WsHandshakeRequestResult::BadRequest;
        range_int<0, 10> digit;
        if (!digit.try_set(
                (range_int{byte_value(version.ptr[i.index()])} - range_int<'0', '0' + 1>{})
                    .value()) ||
            !version_number.try_set((version_number.scaled_by<10>() + digit).value()))
            return WsHandshakeRequestResult::BadRequest;
    }
    if (version_number.value() > 255) return WsHandshakeRequestResult::BadRequest;
    if (version_number.value() != 13) return WsHandshakeRequestResult::VersionRequired;
    if (required_subprotocol.len.value() != 0) {
        if (!ws_valid_subprotocol(required_subprotocol))
            return WsHandshakeRequestResult::BadRequest;
        bool offered = false;
        for (::safecpp::range_int<0> i; i < range_int{parsed.header_count}.value(); ++i) {
            const Header& header = parsed.headers[i.index()];
            if (!name_is(header.name, "sec-websocket-protocol", 22)) continue;
            CommaItems items{header.value};
            do {
                const Str item = items.item();
                offered |= item.eq(required_subprotocol);
            } while (items.advance());
        }
        if (!offered) return WsHandshakeRequestResult::BadRequest;
    }
    WsDeflateAgreement selected{};
    if (!ws_select_deflate_offer(parsed.headers, parsed.header_count, &selected))
        return WsHandshakeRequestResult::BadRequest;
    if (downstream_deflate) *downstream_deflate = selected;
    if (storage == nullptr) return WsHandshakeRequestResult::Ready;
    if (!encode_accept(key, storage, storage_capacity))
        return WsHandshakeRequestResult::InternalError;
    if (!append_request_protocols(parsed, storage, storage_capacity, out_offers_len))
        return WsHandshakeRequestResult::BadRequest;
    return WsHandshakeRequestResult::Ready;
}

[[nodiscard]] bool ws_handshake_response_matches(const ParsedResponse& response,
                                                 const u8* storage,
                                                 i64 offers_len,
                                                 Str required_subprotocol,
                                                 WsDeflateAgreement* upstream_deflate,
                                                 bool opaque_extensions) {
    if (upstream_deflate) *upstream_deflate = {};
    if (storage == nullptr || offers_len < 0 ||
        offers_len > (range_int<SlicePool::kSliceSize, __int128_t{SlicePool::kSliceSize} + 1>{} -
                      kAcceptLength)
                         .value() ||
        (required_subprotocol.len.value() != 0 && !ws_valid_subprotocol(required_subprotocol)) ||
        response.header_count > kMaxHeaders || response.version != HttpVersion::Http11 ||
        response.status_code != 101 || response.headers_truncated)
        return false;
    WsDeflateAgreement selected{};
    if (upstream_deflate &&
        !ws_accept_deflate_response(response.headers, response.header_count, &selected))
        return false;
    bool upgrade_seen = false;
    bool accept_seen = false;
    bool protocol_seen = false;
    bool upgrade_ok = false;
    bool connection_upgrade = false;
    bool protocol_ok = required_subprotocol.len.value() == 0;
    for (::safecpp::range_int<0> i; i < range_int{response.header_count}.value(); ++i) {
        const Header& header = response.headers[i.index()];
        if (name_is(header.name, "upgrade", 7)) {
            if (upgrade_seen) return false;
            upgrade_seen = true;
            const Str kValue = trim_ows(header.value);
            upgrade_ok =
                kValue.len.value() == 9 && http_header_name_eq_ci(kValue.ptr, 9, "websocket", 9);
        } else if (name_is(header.name, "connection", 10)) {
            if (!connection_value_is_valid(header.value, &connection_upgrade)) return false;
        } else if (name_is(header.name, "sec-websocket-extensions", 24)) {
            const Str kValue = trim_ows(header.value);
            if (kValue.len.value() != 0 && !upstream_deflate && !opaque_extensions) return false;
        } else if (name_is(header.name, "sec-websocket-accept", 20)) {
            if (accept_seen) return false;
            accept_seen = true;
            const Str kValue = trim_ows(header.value);
            if (kValue.len.value() != range_constant<kWsHandshakeAcceptLength>().value() ||
                !rut_crypto_equal_v1(
                    reinterpret_cast<const u8*>(kValue.ptr), storage, kWsHandshakeAcceptLength))
                return false;
        } else if (name_is(header.name, "sec-websocket-protocol", 22)) {
            if (protocol_seen) return false;
            protocol_seen = true;
            const Str kValue = trim_ows(header.value);
            protocol_ok =
                protocol_token_valid(kValue) &&
                offered_protocol_exists(storage, offers_len, kValue) &&
                (required_subprotocol.len.value() == 0 || kValue.eq(required_subprotocol));
        }
    }
    const bool kValid =
        upgrade_seen && upgrade_ok && connection_upgrade && accept_seen && protocol_ok;
    if (kValid && upstream_deflate) *upstream_deflate = selected;
    return kValid;
}

[[nodiscard]] i64 ws_build_h1_handshake(const ParsedRequest& request,
                                        u8* output,
                                        i64 capacity,
                                        u8* storage,
                                        i64 storage_capacity,
                                        i64* offers_len) {
    if (!output || !storage || !offers_len || request.header_count > kMaxHeaders ||
        request.method != HttpMethod::CONNECT || !request.path.len.value() ||
        request.path.ptr[0] != '/')
        return 0;
    u8 nonce[16];
    u8 key[32];
    u32 key_len = 0;
    if (RAND_bytes(nonce, sizeof(nonce)) != 1 ||
        !rut_crypto_base64_encode_v1(nonce, sizeof(nonce), key, sizeof(key), &key_len) ||
        key_len != 24)
        return 0;
    if (capacity < 0 || storage_capacity < 0) return 0;
    i64 used = 0;
    auto put = [&] [[nodiscard]] (Str text) {
        i64 next = 0;
        if (add_overflow(used, text.len.value(), &next) || next > capacity) return false;
        __builtin_memcpy(output + used, text.ptr, text.len.to_u64());
        used = next;
        return true;
    };
    if (!put(lit_str("GET ")) || !put(request.path) ||
        !put(lit_str(
            " HTTP/1.1\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: ")) ||
        !put({reinterpret_cast<const char*>(key), key_len}) || !put(lit_str("\r\n")))
        return 0;
    for (::safecpp::range_int<0> i; i < range_int{request.header_count}.value(); ++i) {
        const auto& h = request.headers[i.index()];
        if (name_is(h.name, "connection", 10) || name_is(h.name, "upgrade", 7) ||
            name_is(h.name, "sec-websocket-key", 17) || name_is(h.name, "sec-websocket-accept", 20))
            continue;
        if (!put(h.name) || !put(lit_str(": ")) || !put(h.value) || !put(lit_str("\r\n"))) return 0;
    }
    if (!put(lit_str("\r\n")) ||
        ws_prepare_handshake(output, used, storage, storage_capacity, offers_len) !=
            WsHandshakeRequestResult::Ready)
        return 0;
    return used;
}

[[nodiscard]] i64 ws_restrict_subprotocol(u8* request,
                                          i64 header_len,
                                          i64 total_len,
                                          Str required_subprotocol) {
    constexpr i64 kSliceCapacity = SlicePool::kSliceSize;
    using Count = range_int<0, kSliceCapacity + 1>;
    using SliceSlot = range_int<0, kSliceCapacity>;
    range_int<1, kSliceCapacity + 1> required_len;
    range_int<4, kSliceCapacity + 1> header_size;
    Count total;
    if (request == nullptr || !header_size.try_set(header_len) || !total.try_set(total_len) ||
        header_size > total.value() || !required_len.try_set(required_subprotocol.len.value()) ||
        !ws_valid_subprotocol(required_subprotocol))
        return 0;
    const Str headers{reinterpret_cast<const char*>(request), header_size};
    const auto last = header_size - range_constant<1>();
    Count read;
    Count write;
    bool selected = false;
    while (read < header_size.value()) {
        auto end = read;
        while (end < last.value()) {
            SliceSlot start;
            if (!start.try_set(end.value())) return 0;
            const auto remaining = (last - end).max(range_constant<0>());
            const auto* carriage_return = reinterpret_cast<const u8*>(
                __builtin_memchr(request + start.index(), '\r', remaining.to_u64()));
            if (!carriage_return) return 0;
            range_int<0, kSliceCapacity - 1> position;
            if (!position.try_set(carriage_return - request)) return 0;
            if (request[(position + range_constant<1>()).index()] == '\n') {
                end = position;
                break;
            }
            end = position + range_constant<1>();
        }
        if (end >= last.value()) return 0;
        Count next;
        if (!next.try_set_at_most(end + range_constant<2>(), header_size)) return 0;
        const auto line_size = (end - read).max(range_constant<0>());
        SliceSlot line_start;
        if (!line_start.try_set(read.value())) return 0;
        const auto* separator = reinterpret_cast<const u8*>(
            __builtin_memchr(request + line_start.index(), ':', line_size.to_u64()));
        Count colon = end;
        if (separator && !colon.try_set(separator - request)) return 0;
        const bool is_protocol =
            colon < end.value() &&
            name_is(headers.slice(read.value(), colon.value()), "sec-websocket-protocol", 22);
        if (is_protocol) {
            bool contains = false;
            Count start;
            if (!start.try_set_at_most(colon + range_constant<1>(), end)) return 0;
            while (start < end.value()) {
                SliceSlot token_start;
                if (!token_start.try_set(start.value())) return 0;
                const auto remaining = (end - start).max(range_constant<0>());
                const auto* comma = reinterpret_cast<const u8*>(
                    __builtin_memchr(request + token_start.index(), ',', remaining.to_u64()));
                Count stop = end;
                if (comma && !stop.try_set(comma - request)) return 0;
                contains |=
                    trim_ows(headers.slice(start.value(), stop.value())).eq(required_subprotocol);
                if (stop == end.value()) break;
                if (!start.try_set_at_most(stop + range_constant<1>(), end)) return 0;
            }
            if (!selected && contains) {
                static constexpr char kHeader[] = "Sec-WebSocket-Protocol:";
                constexpr i64 kHeaderBytes = sizeof(kHeader) - 1;
                const auto length = range_constant<kHeaderBytes + 2>() + required_len;
                if (length > (next - read).value()) return 0;
                const auto token_begin = write + range_constant<kHeaderBytes>();
                const auto terminator = token_begin + required_len;
                range_int<2, kSliceCapacity + 1> output_end;
                if (!output_end.try_set_at_most(terminator + range_constant<2>(), next)) return 0;
                SliceSlot field_slot, token_slot;
                if (!field_slot.try_set(write.value()) || !token_slot.try_set(token_begin.value()))
                    return 0;
                const auto crlf = output_end - range_constant<2>();
                __builtin_memcpy(request + field_slot.index(), kHeader, sizeof(kHeader) - 1);
                __builtin_memcpy(
                    request + token_slot.index(), required_subprotocol.ptr, required_len.to_u64());
                request[crlf.index()] = '\r';
                request[(crlf + range_constant<1>()).index()] = '\n';
                write = output_end;
                selected = true;
            }
        } else {
            SliceSlot destination, source;
            const auto line = (next - read).max(range_constant<0>());
            if (!destination.try_set(write.value()) || !source.try_set(read.value()) ||
                !write.try_set_at_most(write + line, next))
                return 0;
            __builtin_memmove(
                request + destination.index(), request + source.index(), line.to_u64());
        }
        read = next;
    }
    if (!selected) return 0;
    const auto trailing = (total - header_size).max(range_constant<0>());
    Count final_total;
    if (!final_total.try_set_at_most(write + trailing, total)) return 0;
    if (trailing > 0) {
        SliceSlot destination, source;
        if (!destination.try_set(write.value()) || !source.try_set(header_size.value())) return 0;
        __builtin_memmove(
            request + destination.index(), request + source.index(), trailing.to_u64());
    }
    return write.value();
}

}  // namespace rut
