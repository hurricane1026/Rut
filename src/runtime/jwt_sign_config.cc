#include "rut/runtime/jwt_sign_config.h"

#include "rut/runtime/json.h"
#include "rut/runtime/jwt_claims.h"
#include "rut/runtime/rs256_policy.h"
#include "safecpp/checked_index_range.h"

namespace rut {
bool JwtSignConfig::parse(Str configuration, bool reissue, bool validate_source) {
    *this = {};
    json::Document doc;
    if (!doc.parse(configuration) || doc.nodes[0].kind != json::Kind::Object) return false;
    u64 seen = 0;
    for (auto n : doc.children(0)) {
        json::Writer name{doc.scratch};
        if (!doc.string(doc.nodes[n.index()].key, name)) return false;
        const Str key{doc.scratch, name.len};
        char* output = nullptr;
        i64 capacity = 0;
        i64* length = nullptr;
        u64 flag = 0;
        if (key.eq(lit_str("issuer"))) {
            output = issuer;
            capacity = sizeof(issuer);
            length = &issuer_len;
            flag = 1;
        } else if (key.eq(lit_str("audience"))) {
            output = audience;
            capacity = sizeof(audience);
            length = &audience_len;
            flag = 2;
        } else if (key.eq(lit_str("kid"))) {
            output = kid;
            capacity = sizeof(kid);
            length = &kid_len;
            flag = 4;
        } else if (key.eq(lit_str("scope"))) {
            output = scope;
            capacity = sizeof(scope);
            length = &scope_len;
            flag = 8;
        } else if (key.eq(lit_str("ttl"))) {
            if (doc.nodes[n.index()].kind != json::Kind::Number ||
                !json::integer(doc.raw(n.value()), ttl) || ttl <= 0 || ttl > 86400)
                return false;
            seen |= 16u;
            continue;
        } else if (key.eq(lit_str("source")) && reissue) {
            if (doc.nodes[n.index()].kind != json::Kind::Object) return false;
            Str raw = doc.raw(n.value());
            range_int<1, 8193> size;
            if (!size.try_set(raw.len.value())) return false;
            source_len = size.value();
            __builtin_memcpy(source, raw.ptr, size.to_u64());
            seen |= 32u;
            continue;
        } else
            return false;
        json::Writer value{output, capacity};
        if (!doc.string(n.value(), value) || !value.ok || value.len <= 0) return false;
        *length = value.len;
        seen |= flag;
    }
    if (seen != (reissue ? 63u : 31u) || !jwt_scope_list_valid({scope, scope_len})) return false;
    for (::safecpp::range_int<0> i; i < issuer_len; ++i)
        if (byte_value(issuer[i.index()]) < 0x20 || issuer[i.index()] == 0x7f) return false;
    for (::safecpp::range_int<0> i; i < audience_len; ++i)
        if (byte_value(audience[i.index()]) < 0x20 || audience[i.index()] == 0x7f) return false;
    for (::safecpp::range_int<0> i; i < kid_len; ++i)
        if (kid[i.index()] < 0x21 || kid[i.index()] > 0x7e) return false;
    if (reissue && validate_source) {
        Rs256Policy trust;
        if (!trust.load(source_policy()) || !trust.required_type().len.value()) return false;
    }
    return true;
}
}  // namespace rut
