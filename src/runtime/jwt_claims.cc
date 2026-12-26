#include "rut/runtime/jwt_claims.h"

#include "rut/common/range_int.h"
#include "rut/common/types.h"
#include "rut/runtime/auth.h"
#include "rut/runtime/crypto_c.h"
#include "rut/runtime/json.h"
#include "safecpp/checked_index_range.h"

namespace rut {
namespace {

[[nodiscard]] i64 member(json::Document& document, Str name) {
    for (auto node : document.children(0)) {
        json::Writer key{document.scratch};
        if (!document.string(document.nodes[node.index()].key, key)) return json::kNone;
        if (Str{document.scratch, key.len}.eq(name)) return node.value();
    }
    return json::kNone;
}

[[nodiscard]] bool string_matches(json::Document& document, i64 node, Str expected) {
    if (node == json::kNone) return false;
    json::Writer value{document.scratch};
    return document.string(node, value) && Str{document.scratch, value.len}.eq(expected);
}

[[nodiscard]] bool date(json::Document& document, i64 node, i64* value) {
    return value && node >= 0 && node < document.count &&
           document.nodes[node].kind == json::Kind::Number &&
           json::integer(document.raw(node), *value);
}

bool scope_token_byte(unsigned char c) {
    return c == 0x21 || (c >= 0x23 && c <= 0x5b) || (c >= 0x5d && c <= 0x7e);
}

// Validate the entire list even after a match, so a malformed suffix cannot
// authorize a permission or be emitted by the issuer. Views are never retained.
[[nodiscard]] bool scope_list_matches(Str scopes, Str required, bool* found) {
    if (!found) return false;
    *found = false;
    if (scopes.ptr == nullptr || scopes.len.value() <= 0 || scopes.len.value() > json::kMaxBytes)
        return false;
    range_int<0, json::kMaxBytes + 3> start;
    for (range_int<0, json::kMaxBytes + 2> i; i <= scopes.len.value(); ++i) {
        bool boundary = (i == scopes.len.value());
        if (!boundary) {
            range_int<0, json::kMaxBytes> byte_idx;
            if (!byte_idx.try_set(i.value())) return false;
            const unsigned char c = byte_value(scopes.ptr[byte_idx.index()]);
            if (c == ' ')
                boundary = true;
            else if (!scope_token_byte(c))
                return false;
        }
        if (boundary) {
            if (i.value() == start.value()) return false;
            *found |= scopes.slice(start.value(), i.value()).eq(required);
            start = i + range_constant<1>();
        }
    }
    return true;
}

}  // namespace

bool jwt_claims_valid(
    json::Document& document, Str claims, Str issuer, Str audience, i64 unix_seconds) {
    if (claims.ptr == nullptr || claims.len.value() <= 0 || issuer.ptr == nullptr ||
        audience.ptr == nullptr || issuer.len.value() <= 0 || audience.len.value() <= 0 ||
        unix_seconds <= 0 || !document.parse(claims) ||
        document.nodes[0].kind != json::Kind::Object)
        return false;
    // The shared parser rejects all duplicate decoded object keys, including
    // escaped aliases, and enforces byte/node/depth and UTF-8 bounds.
    const i64 kSubject = member(document, lit_str("sub"));
    if (kSubject == json::kNone) return false;
    json::Writer subject{document.scratch};
    if (!document.string(kSubject, subject) || subject.len == 0) return false;
    if (!string_matches(document, member(document, lit_str("iss")), issuer)) return false;

    const i64 kAudience = member(document, lit_str("aud"));
    if (kAudience == json::kNone) return false;
    bool matches = false;
    if (document.nodes[kAudience].kind == json::Kind::String) {
        matches = string_matches(document, kAudience, audience);
    } else if (document.nodes[kAudience].kind == json::Kind::Array) {
        for (auto node : document.children(kAudience)) {
            json::Writer value{document.scratch};
            if (!document.string(node.value(), value) || value.len == 0) return false;
            matches |= Str{document.scratch, value.len}.eq(audience);
        }
    } else {
        return false;
    }
    if (!matches) return false;

    i64 expires = 0;
    if (!date(document, member(document, lit_str("exp")), &expires) || expires <= unix_seconds)
        return false;
    const i64 kNotBefore = member(document, lit_str("nbf"));
    i64 not_before = 0;
    if (kNotBefore != json::kNone &&
        (!date(document, kNotBefore, &not_before) || not_before > unix_seconds))
        return false;
    const i64 kIssuedAt = member(document, lit_str("iat"));
    i64 issued_at = 0;
    return kIssuedAt == json::kNone ||
           (date(document, kIssuedAt, &issued_at) && issued_at <= unix_seconds);
}

bool jwt_claims_valid_with_lifetime(json::Document& document,
                                    Str claims,
                                    Str issuer,
                                    Str audience,
                                    i64 unix_seconds,
                                    i64 max_age_seconds,
                                    i64 max_lifetime_seconds) {
    if (max_age_seconds <= 0 || max_lifetime_seconds <= 0 ||
        !jwt_claims_valid(document, claims, issuer, audience, unix_seconds))
        return false;

    i64 issued_at = 0;
    i64 expires = 0;
    if (!date(document, member(document, lit_str("iat")), &issued_at) || issued_at <= 0 ||
        !date(document, member(document, lit_str("exp")), &expires) || expires <= 0 ||
        issued_at > unix_seconds || unix_seconds >= expires || expires <= issued_at)
        return false;

    range_int<1> issued, expiry, now;
    if (!issued.try_set(issued_at) || !expiry.try_set(expires) || !now.try_set(unix_seconds))
        return false;
    return now - issued <= max_age_seconds && expiry - issued <= max_lifetime_seconds;
}

bool jwt_scope_token_valid(Str token) {
    if (token.ptr == nullptr || token.len.value() <= 0 || token.len.value() > json::kMaxBytes)
        return false;
    for (::safecpp::range_int<0> i; i < token.len.value(); ++i) {
        const auto kByte = byte_value(token.ptr[i.index()]);
        if (!scope_token_byte(kByte)) return false;
    }
    return true;
}

bool jwt_scope_list_valid(Str scopes) {
    bool ignored = false;
    return scope_list_matches(scopes, {}, &ignored);
}

bool jwt_has_scope(json::Document& document, Str claims, Str required) {
    if (required.ptr == nullptr || required.len.value() <= 0 ||
        required.len.value() > json::kMaxBytes)
        return false;
    if (!jwt_scope_token_valid(required)) return false;
    if (claims.ptr == nullptr || claims.len.value() <= 0 || !document.parse(claims) ||
        document.nodes[0].kind != json::Kind::Object)
        return false;
    const i64 kScope = member(document, lit_str("scope"));
    if (kScope == json::kNone) return false;
    json::Writer decoded{document.scratch};
    if (!document.string(kScope, decoded) || decoded.len == 0) return false;
    bool found = false;
    return scope_list_matches({document.scratch, decoded.len}, required, &found) && found;
}

namespace {

bool scope_set_matches(json::Document& document,
                       Str claims,
                       Str required_scopes,
                       bool require_all) {
    constexpr u32 kMaxRequiredBytes = 1024;
    if (required_scopes.len.value() > range_constant<kMaxRequiredBytes>().value() ||
        !jwt_scope_list_valid(required_scopes))
        return false;
    // Preserve required bytes even when the caller borrowed document scratch.
    char required[kMaxRequiredBytes];
    for (range_int<0, __int128_t{kMaxRequiredBytes} + 1> i; i < required_scopes.len.value(); ++i) {
        range_int<0, kMaxRequiredBytes> byte_idx;
        if (!byte_idx.try_set(i.value())) return false;
        byte_idx.at(required) = required_scopes.ptr[byte_idx.index()];
    }
    if (claims.ptr == nullptr || claims.len.value() <= 0 || !document.parse(claims) ||
        document.nodes[0].kind != json::Kind::Object)
        return false;
    const i64 kScope = member(document, lit_str("scope"));
    if (kScope == json::kNone) return false;
    json::Writer decoded{document.scratch};
    if (!document.string(kScope, decoded)) return false;
    const Str kGranted{document.scratch, decoded.len};
    if (!jwt_scope_list_valid(kGranted)) return false;
    bool any = false;
    range_int<0, __int128_t{kMaxRequiredBytes} + 3> start;
    for (range_int<0, __int128_t{kMaxRequiredBytes} + 2> i; i <= required_scopes.len.value(); ++i) {
        if (i != required_scopes.len.value()) {
            range_int<0, kMaxRequiredBytes> byte_idx;
            if (!byte_idx.try_set(i.value())) return false;
            if (byte_idx.at(required) != ' ') continue;
        }
        bool found = false;
        if (!scope_list_matches(
                kGranted,
                Str{required, required_scopes.len.value()}.slice(start.value(), i.value()),
                &found) ||
            (require_all && !found))
            return false;
        any |= found;
        start = i + range_constant<1>();
    }
    return require_all || any;
}

}  // namespace

bool jwt_has_all_scopes(json::Document& document, Str claims, Str required_scopes) {
    return scope_set_matches(document, claims, required_scopes, true);
}

bool jwt_has_any_scope(json::Document& document, Str claims, Str required_scopes) {
    return scope_set_matches(document, claims, required_scopes, false);
}

bool jwt_certificate_bound(json::Document& document, Str claims, Str certificate_sha256) {
    if (!sha256_hex_format_valid(certificate_sha256) || claims.ptr == nullptr ||
        claims.len.value() <= 0 || !document.parse(claims) ||
        document.nodes[0].kind != json::Kind::Object)
        return false;
    const i64 kConfirmation = member(document, lit_str("cnf"));
    if (kConfirmation == json::kNone || document.nodes[kConfirmation].kind != json::Kind::Object)
        return false;
    const i64 kThumbprint = document.nodes[kConfirmation].child;
    // This profile admits one confirmation method and never falls back to
    // another key/certificate claim when the certificate binding is missing.
    if (kThumbprint == json::kNone || document.nodes[kThumbprint].next != json::kNone) return false;
    json::Writer key{document.scratch};
    if (!document.string(document.nodes[kThumbprint].key, key) ||
        !Str{document.scratch, key.len}.eq(lit_str("x5t#S256")))
        return false;
    json::Writer thumbprint{document.scratch};
    if (!document.string(kThumbprint, thumbprint) || thumbprint.len != 43) return false;

    u8 digest[32]{};
    const auto kNibble = [](char value) -> u8 {
        const auto kRaw =
            value <= '9'
                ? (range_int{value} - range_constant<'0'>()).max(range_constant<0>()).to_u64()
                : (range_int{value} - range_constant<'a' - 10>()).max(range_constant<0>()).to_u64();
        return bounded_remainder<16>(kRaw).to<u8>();
    };
    const char* hex = certificate_sha256.ptr;
    for (const auto i : ::safecpp::checked_index_range<32>::constant<32>()) {
        const u8 kHigh = kNibble(*hex++);
        const u8 kLow = kNibble(*hex++);
        digest[i.index()] = bounded_remainder<256>(shift_left_bits<4u>(range_int{kHigh}.to_u64()) |
                                                   range_int{kLow}.to_u64())
                                .to<u8>();
    }
    u8 encoded[45]{};
    u32 length = 0;
    if (!rut_crypto_base64_encode_v1(digest, sizeof(digest), encoded, sizeof(encoded), &length) ||
        length != 44 || encoded[43] != '=')
        return false;
    for (const auto i : ::safecpp::checked_index_range<43>::constant<43>()) {
        if (encoded[i.index()] == '+') encoded[i.index()] = '-';
        if (encoded[i.index()] == '/') encoded[i.index()] = '_';
    }
    // Comparing the canonical encoding also rejects nonzero unused padding
    // bits, standard Base64 alphabet, padding, whitespace and truncation.
    return rut_crypto_equal_v1(encoded, reinterpret_cast<const u8*>(document.scratch), 43) != 0;
}

bool jwt_has_group(json::Document& document, Str claims, Str required) {
    if (required.ptr == nullptr || required.len.value() <= 0 ||
        required.len.value() > json::kMaxBytes || claims.ptr == nullptr ||
        claims.len.value() <= 0 || !document.parse(claims) ||
        document.nodes[0].kind != json::Kind::Object)
        return false;
    const i64 kGroups = member(document, lit_str("groups"));
    if (kGroups == json::kNone || document.nodes[kGroups].kind != json::Kind::Array ||
        document.nodes[kGroups].child == json::kNone)
        return false;

    // Membership is exact, but validate every entry even after a match so a
    // malformed suffix cannot turn an invalid policy document into success.
    bool found = false;
    for (auto node : document.children(kGroups)) {
        json::Writer value{document.scratch};
        if (!document.string(node.value(), value) || value.len == 0) return false;
        found |= Str{document.scratch, value.len}.eq(required);
    }
    return found;
}

}  // namespace rut
