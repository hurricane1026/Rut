#include "rut/runtime/oauth_introspection.h"

#include "rut/common/http_header_validation.h"
#include "rut/common/integer_types.h"
#include "rut/common/modular_int.h"
#include "rut/common/types.h"
#include "rut/runtime/auth.h"
#include "rut/runtime/crypto_c.h"
#include "rut/runtime/json.h"
#include "rut/runtime/jwt_claims.h"
#include "safecpp/checked_index_range.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>

namespace rut {
namespace {
[[nodiscard]] bool string_value(json::Document& doc, i64 node, json::Writer& output) {
    return node != json::kNone && doc.string(node, output);
}

[[nodiscard]] bool date_value(json::Document& doc, i64 node, i64* value) {
    return value && node >= 0 && node < doc.count && doc.nodes[node].kind == json::Kind::Number &&
           json::integer(doc.raw(node), *value) && *value >= 0;
}
bool service_authorization_valid(Str authorization, bool allow_bearer) {
    if (!authorization.ptr || authorization.len.value() > 2048) return false;
    const bool kBasic =
        authorization.len.value() > 6 && http_header_name_eq_ci(authorization.ptr, 6, "Basic ", 6);
    const bool kBearer = allow_bearer && authorization.len.value() > 7 &&
                         http_header_name_eq_ci(authorization.ptr, 7, "Bearer ", 7);
    if (!kBasic && !kBearer) return false;
    for (::safecpp::range_int<0> i; i < authorization.len.value(); ++i) {
        const auto kByte = byte_value(authorization.ptr[i.index()]);
        if (kByte < 0x20 || kByte > 0x7e) return false;
    }
    return true;
}

bool hex_byte(char byte) {
    return (byte >= '0' && byte <= '9') || (byte >= 'a' && byte <= 'f') ||
           (byte >= 'A' && byte <= 'F');
}

template <i64 Step = 1, i64 Begin, __int128_t End>
void advance_resource_cursor(range_int<Begin, End>& cursor) {
    if (!cursor.try_set((cursor + range_constant<Step>()).value()))
        RUT_TRAP("OAuth resource cursor exceeds its bounded input");
}

bool resource_identifier_valid(Str resource) {
    range_int<9, 1025> length;
    if (!resource.ptr || !length.try_set(resource.len.value()) ||
        !http_header_name_eq_ci(resource.ptr, 8, "https://", 8))
        return false;
    using ResourceCursor = range_int<8, 1027>;
    using ResourceByteIndex = range_int<0, 1024>;
    const auto last = length - range_constant<1>();
    ResourceByteIndex idx;
    ResourceCursor end;
    while (idx.try_set_at_most(end, last) && resource.ptr[idx.index()] != '/' &&
           resource.ptr[idx.index()] != '?')
        advance_resource_cursor(end);
    if (end == 8) return false;
    ResourceCursor port;
    if (resource.ptr[8] == '[') {
        range_int<9, 1026> close;
        while (close < end.value() && idx.try_set_at_most(close, last) &&
               resource.ptr[idx.index()] != ']')
            advance_resource_cursor(close);
        char address[INET6_ADDRSTRLEN];
        range_int<0, sizeof(address)> address_len;
        if (close.value() == end.value() || close == 9 ||
            !address_len.try_set((close - range_constant<9>()).value()))
            return false;
        for (range_int<0, sizeof(address)> i; i < address_len.value(); advance_resource_cursor(i)) {
            if (!idx.try_set_at_most(range_constant<9>() + i, last)) return false;
            const char kByte = resource.ptr[idx.index()];
            if (!hex_byte(kByte) && kByte != ':' && kByte != '.') return false;
            i.at(address) = kByte;
        }
        address_len.at(address) = 0;
        struct in6_addr parsed{};
        if (inet_pton(AF_INET6, address, &parsed) != 1) return false;
        port = close + range_constant<1>();
        if (port != end.value() &&
            (!idx.try_set_at_most(port, last) || resource.ptr[idx.index()] != ':'))
            return false;
    } else {
        ResourceCursor host_end;
        while (host_end < end.value() && idx.try_set_at_most(host_end, last) &&
               resource.ptr[idx.index()] != ':')
            advance_resource_cursor(host_end);
        if (host_end == 8 || (host_end - range_constant<8>()).value() > 253) return false;
        range_int<0, 65> label;
        for (ResourceCursor i; i < host_end.value() && idx.try_set_at_most(i, last);
             advance_resource_cursor(i)) {
            const char kByte = resource.ptr[idx.index()];
            if (kByte == '.') {
                ResourceByteIndex prev;
                if (label == 0 || !prev.try_set_at_most(i - range_constant<1>(), last) ||
                    resource.ptr[prev.index()] == '-')
                    return false;
                label = {};
            } else {
                const bool kLetter =
                    (kByte >= 'a' && kByte <= 'z') || (kByte >= 'A' && kByte <= 'Z');
                const bool kDigit = kByte >= '0' && kByte <= '9';
                if (!kLetter && !kDigit && kByte != '-') return false;
                if (label == 0 && kByte == '-') return false;
                if (!label.try_set((label + range_constant<1>()).value())) return false;
                if (label > 63) return false;
            }
        }
        ResourceByteIndex host_last;
        if (label == 0 || !host_last.try_set_at_most(host_end - range_constant<1>(), last) ||
            resource.ptr[host_last.index()] == '-')
            return false;
        port = host_end;
    }
    if (port < end.value()) {
        advance_resource_cursor(port);
        if (port == end.value()) return false;
        range_int<0, 65536> number;
        for (; port < end.value() && idx.try_set_at_most(port, last);
             advance_resource_cursor(port)) {
            const char kByte = resource.ptr[idx.index()];
            if (kByte < '0' || kByte > '9') return false;
            range_int<0, 10> digit;
            const auto code = range_int{byte_value(kByte)};
            if (!digit.try_set((code - range_int<'0', '0' + 1>{}).value()) ||
                !number.try_set((number.scaled_by<10>() + digit).value()))
                return false;
        }
        if (number.value() == 0) return false;
    }
    // RFC 3986 pchar plus path/query separators; percent escapes are preserved,
    // not decoded. No userinfo, fragment, raw control, Unicode or backslash.
    for (ResourceCursor i = end; idx.try_set_at_most(i, last); advance_resource_cursor(i)) {
        const char kByte = resource.ptr[idx.index()];
        if (kByte == '%') {
            ResourceByteIndex h1, h2;
            if (!h1.try_set_at_most(i + range_constant<1>(), last) ||
                !h2.try_set_at_most(i + range_constant<2>(), last) ||
                !hex_byte(resource.ptr[h1.index()]) || !hex_byte(resource.ptr[h2.index()]))
                return false;
            advance_resource_cursor<2>(i);
        } else {
            const bool kAllowed =
                (kByte >= 'a' && kByte <= 'z') || (kByte >= 'A' && kByte <= 'Z') ||
                (kByte >= '0' && kByte <= '9') || kByte == '-' || kByte == '.' || kByte == '_' ||
                kByte == '~' || kByte == '!' || kByte == '$' || kByte == '&' || kByte == '\'' ||
                kByte == '(' || kByte == ')' || kByte == '*' || kByte == '+' || kByte == ',' ||
                kByte == ';' || kByte == '=' || kByte == ':' || kByte == '@' || kByte == '/' ||
                kByte == '?';
            if (!kAllowed) return false;
        }
    }
    return true;
}

[[nodiscard]] bool unreserved(u8 byte) {
    return (byte >= 'a' && byte <= 'z') || (byte >= 'A' && byte <= 'Z') ||
           (byte >= '0' && byte <= '9') || byte == '-' || byte == '.' || byte == '_' || byte == '~';
}

void form_value(Str value, json::Writer& form) {
    constexpr char kHex[] = "0123456789ABCDEF";
    for (::safecpp::range_int<0> i; i < value.len.value(); ++i) {
        const auto kByte = byte_value(value.ptr[i.index()]);
        if (unreserved(kByte)) {
            form.put(value.ptr[i.index()]);
        } else {
            const u64 kCode = kByte;
            form.put('%');
            form.put(kHex[shift_right_bits<4u>(kCode)]);
            form.put(kHex[kCode & 15u]);
        }
    }
}

bool form_request(Str body, Str authorization, json::Writer& output) {
    output.text(
        lit_str("{\"method\":\"POST\",\"headers\":{\"Content-Type\":"
                "\"application/x-www-form-urlencoded\",\"Accept\":\"application/json\","
                "\"Authorization\":"));
    if (!json::quote(authorization, output)) return false;
    output.text(lit_str("},\"body\":"));
    if (!json::quote(body, output)) return false;
    output.put('}');
    return output.ok;
}
}  // namespace

[[nodiscard]] bool oauth_form_component(Str value, json::Writer& output) {
    if (!value.ptr || value.len.value() <= 0 || value.len.value() > 512) return false;
    form_value(value, output);
    return output.ok;
}

[[nodiscard]] bool oauth_pkce_s256(Str verifier, json::Writer& output) {
    range_int<43, 129> length;
    if (!verifier.ptr || !length.try_set(verifier.len.value())) return false;
    for (::safecpp::range_int<0> i; i < length.value(); ++i) {
        if (!unreserved(byte_value(verifier.ptr[i.index()]))) return false;
    }
    u8 digest[32];
    u8 encoded[45];
    using Size = decltype(rut_crypto_span_v1::len);
    Size size = 0;
    if (!rut_crypto_digest_v1(RUT_CRYPTO_SHA256_V1,
                              reinterpret_cast<const u8*>(verifier.ptr),
                              length.to<Size>(),
                              nullptr,
                              0,
                              0,
                              digest,
                              sizeof(digest),
                              &size) ||
        size != sizeof(digest) ||
        !rut_crypto_base64_encode_v1(digest, sizeof(digest), encoded, sizeof(encoded), &size) ||
        size != 44 || encoded[43] != '=')
        return false;
    for (const auto i : ::safecpp::checked_index_range<43>::constant<43>()) {
        const auto kByte = reinterpret_cast<const char*>(encoded)[i.index()];
        output.put(kByte == '+' ? '-' : kByte == '/' ? '_' : kByte);
    }
    return output.ok;
}

bool oauth_client_basic_authorization(Str client_id, Str client_secret, json::Writer& output) {
    const auto kValid = [](Str value) {
        if (!value.ptr || value.len.value() <= 0 || value.len.value() > 256) return false;
        for (::safecpp::range_int<0> i; i < value.len.value(); ++i) {
            const auto kByte = byte_value(value.ptr[i.index()]);
            if (kByte < 0x20 || kByte > 0x7e) return false;
        }
        return true;
    };
    if (!kValid(client_id) || !kValid(client_secret)) return false;
    struct Sensitive {
        char userinfo[1530];
        u8 encoded[2041];
        ~Sensitive() { rut_crypto_clear_v1(this, sizeof(*this)); }
    } scratch;
    json::Writer form{scratch.userinfo, sizeof(scratch.userinfo)};
    const auto kComponent = [&](Str value) {
        constexpr char kHex[] = "0123456789ABCDEF";
        for (::safecpp::range_int<0> i; i < value.len.value(); ++i) {
            const auto kByte = byte_value(value.ptr[i.index()]);
            if ((kByte >= 'a' && kByte <= 'z') || (kByte >= 'A' && kByte <= 'Z') ||
                (kByte >= '0' && kByte <= '9') || kByte == '*' || kByte == '-' || kByte == '.' ||
                kByte == '_') {
                form.put(value.ptr[i.index()]);
            } else if (kByte == ' ') {
                form.put('+');
            } else {
                const u64 kCode = kByte;
                form.put('%');
                form.put(kHex[shift_right_bits<4u>(kCode)]);
                form.put(kHex[kCode & 15u]);
            }
        }
    };
    kComponent(client_id);
    form.put(':');
    kComponent(client_secret);
    if (!form.ok) return false;
    // The crypto C API uses a fixed-width ABI; form and output stay signed.
    using Base64AbiSize = decltype(rut_crypto_base64_encode_v1(nullptr, 0, nullptr, 0, nullptr));
    range_int<0, sizeof(scratch.userinfo) + 1> form_length;
    if (!form_length.try_set(form.len)) return false;
    Base64AbiSize native_encoded_length = 0;
    if (!rut_crypto_base64_encode_v1(reinterpret_cast<const u8*>(form.data),
                                     form_length.to<Base64AbiSize>(),
                                     scratch.encoded,
                                     sizeof(scratch.encoded),
                                     &native_encoded_length))
        return false;
    const auto encoded_length = range_int{native_encoded_length};
    range_int<0, __int128_t{INT64_MAX} + 1> capacity, written;
    if (!output.ok || !written.try_set(output.len) || !capacity.try_set(output.cap) ||
        written > capacity.value() ||
        (encoded_length + range_constant<6>()).value() > (capacity - written).value())
        return false;
    output.text(lit_str("Basic "));
    output.text({reinterpret_cast<const char*>(scratch.encoded), encoded_length.value()});
    return output.ok;
}

bool oauth_introspection_request(Str token, Str service_authorization, json::Writer& output) {
    if (token.len.value() > 1024 || !bearer_key_valid(token) ||
        !service_authorization_valid(service_authorization, true))
        return false;
    char body[4096];
    json::Writer form{body, sizeof(body)};
    form.text(lit_str("token="));
    form_value(token, form);
    form.text(lit_str("&token_type_hint=access_token"));
    return form.ok && form_request({body, form.len}, service_authorization, output);
}

bool oauth_client_credentials_request(Str scopes, Str service_authorization, json::Writer& output) {
    if (scopes.len.value() > 1024 || !jwt_scope_list_valid(scopes) ||
        !service_authorization_valid(service_authorization, false))
        return false;
    char body[4096];
    json::Writer form{body, sizeof(body)};
    form.text(lit_str("grant_type=client_credentials&scope="));
    form_value(scopes, form);
    return form.ok && form_request({body, form.len}, service_authorization, output);
}

bool oauth_client_credentials_request(Str scopes,
                                      Str service_authorization,
                                      Str resource,
                                      json::Writer& output) {
    if (scopes.len.value() > 1024 || !jwt_scope_list_valid(scopes) ||
        !service_authorization_valid(service_authorization, false) ||
        !resource_identifier_valid(resource))
        return false;
    char body[4096];
    json::Writer form{body, sizeof(body)};
    form.text(lit_str("grant_type=client_credentials&scope="));
    form_value(scopes, form);
    form.text(lit_str("&resource="));
    form_value(resource, form);
    return form.ok && form_request({body, form.len}, service_authorization, output);
}

bool oauth_token_exchange_request(json::Document& scratch,
                                  Str subject_token,
                                  Str service_authorization,
                                  Str policy_json,
                                  json::Writer& output) {
    if (subject_token.len.value() > 1024 || !bearer_key_valid(subject_token) ||
        !service_authorization_valid(service_authorization, false) || !scratch.parse(policy_json) ||
        scratch.nodes[0].kind != json::Kind::Object)
        return false;
    char scopes[1024], resource[1024];
    json::Writer scope_value{scopes, sizeof(scopes)}, resource_value{resource, sizeof(resource)};
    u32 seen = 0;
    for (auto node : scratch.children(0)) {
        json::Writer key{scratch.scratch};
        if (!scratch.string(scratch.nodes[node.index()].key, key)) return false;
        const Str kName{scratch.scratch, key.len};
        const u32 kBit = kName.eq(lit_str("scope")) ? 1u : kName.eq(lit_str("resource")) ? 2u : 0u;
        if (!kBit || (seen & kBit)) return false;
        seen |= kBit;
        if (!scratch.string(node.value(), kBit == 1 ? scope_value : resource_value)) return false;
    }
    if (seen != 3 || !jwt_scope_list_valid({scopes, scope_value.len}) ||
        !resource_identifier_valid({resource, resource_value.len}))
        return false;
    char body[4096];
    json::Writer form{body, sizeof(body)};
    form.text(lit_str("grant_type="));
    form_value(lit_str("urn:ietf:params:oauth:grant-type:token-exchange"), form);
    form.text(lit_str("&subject_token_type="));
    form_value(lit_str("urn:ietf:params:oauth:token-type:access_token"), form);
    form.text(lit_str("&requested_token_type="));
    form_value(lit_str("urn:ietf:params:oauth:token-type:access_token"), form);
    form.text(lit_str("&subject_token="));
    form_value(subject_token, form);
    form.text(lit_str("&scope="));
    form_value({scopes, scope_value.len}, form);
    form.text(lit_str("&resource="));
    form_value({resource, resource_value.len}, form);
    return form.ok && form_request({body, form.len}, service_authorization, output);
}

bool oauth_introspection_valid(json::Document& doc, Str claims, Str audience, i64 unix_seconds) {
    if (!claims.ptr || claims.len.value() <= 0 || !audience.ptr || audience.len.value() <= 0 ||
        audience.len.value() > 1024 || unix_seconds <= 0 || !doc.parse(claims) ||
        doc.nodes[0].kind != json::Kind::Object)
        return false;
    const auto kActive = doc.pointer(lit_str("/active"));
    if (kActive == json::kNone || doc.nodes[kActive].kind != json::Kind::Boolean ||
        !doc.raw(kActive).eq(lit_str("true")))
        return false;
    i64 expires = 0;
    if (!date_value(doc, doc.pointer(lit_str("/exp")), &expires) || expires <= unix_seconds)
        return false;
    constexpr Str kDates[] = {lit_str("/nbf"), lit_str("/iat")};
    for (const Str kName : kDates) {
        const auto kDate = doc.pointer(kName);
        i64 value = 0;
        if (kDate != json::kNone && (!date_value(doc, kDate, &value) || value > unix_seconds))
            return false;
    }
    const auto kAudience = doc.pointer(lit_str("/aud"));
    if (kAudience == json::kNone) return false;
    bool matches = false;
    if (doc.nodes[kAudience].kind == json::Kind::String) {
        json::Writer value{doc.scratch};
        matches = string_value(doc, kAudience, value) && Str{doc.scratch, value.len}.eq(audience);
    } else if (doc.nodes[kAudience].kind == json::Kind::Array) {
        for (auto node : doc.children(kAudience)) {
            json::Writer value{doc.scratch};
            if (!string_value(doc, node.value(), value) || !value.len) return false;
            matches |= Str{doc.scratch, value.len}.eq(audience);
        }
    }
    if (!matches) return false;
    const auto kSubject = doc.pointer(lit_str("/sub"));
    if (kSubject != json::kNone) {
        json::Writer value{doc.scratch};
        if (!string_value(doc, kSubject, value) || !value.len) return false;
        for (::safecpp::range_int<0> i; i < value.len; ++i) {
            const auto kByte = byte_value(doc.scratch[i.index()]);
            if (kByte < 0x20 || kByte == 0x7f) return false;
        }
    }
    const auto kScope = doc.pointer(lit_str("/scope"));
    if (kScope != json::kNone) {
        json::Writer value{doc.scratch};
        if (!string_value(doc, kScope, value) || !jwt_scope_list_valid({doc.scratch, value.len}))
            return false;
    }
    const auto kType = doc.pointer(lit_str("/token_type"));
    if (kType != json::kNone) {
        json::Writer value{doc.scratch};
        if (!string_value(doc, kType, value) ||
            !http_header_name_eq_ci(doc.scratch, value.len, "Bearer", 6))
            return false;
    }
    return true;
}
}  // namespace rut
