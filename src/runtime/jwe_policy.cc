#include "rut/runtime/jwe_policy.h"

#include "core/placement_new.h"
#include "rut/runtime/json.h"
#include "rut/runtime/jwe_nested.h"

namespace rut {
bool JwePolicy::parse(Str configuration) {
    if (path_len_ || !configuration.ptr || configuration.len.value() <= 0 ||
        configuration.len.value() > range_constant<Rs256Policy::kMaxText>().value())
        return false;
    json::Document document;
    if (!document.parse(configuration) || document.nodes[0].kind != json::Kind::Object)
        return false;
    i64 policy_node = json::kNone;
    bool has_path = false;
    for (i64 node = document.nodes[0].child; node != json::kNone;
         node = document.nodes[node].next) {
        json::Writer name{document.scratch};
        if (!document.string(document.nodes[node].key, name)) return false;
        const Str field{document.scratch, name.len};
        if (field.eq(lit_str("keyFile")) && !has_path) {
            json::Writer value{path_, 1024};
            if (!document.string(node, value) || !value.ok || value.len <= 0) return false;
            for (i64 i = 0; i < value.len; ++i)
                if (!path_[i]) return false;
            path_len_ = value.len;
            has_path = true;
        } else if (field.eq(lit_str("signing")) && policy_node == json::kNone &&
                   document.nodes[node].kind == json::Kind::Object) {
            policy_node = node;
        } else {
            return false;
        }
    }
    if (!has_path || path_[0] != '/' || policy_node == json::kNone) return false;
    // Only local static signing keys; reject controls the nested verifier does
    // not apply, instead of silently ignoring them.
    for (i64 n = document.nodes[policy_node].child; n != json::kNone; n = document.nodes[n].next) {
        json::Writer name{document.scratch};
        if (!document.string(document.nodes[n].key, name)) return false;
        const Str field{document.scratch, name.len};
        if (!field.eq(lit_str("issuer")) && !field.eq(lit_str("audience")) &&
            !field.eq(lit_str("kids")) && !field.eq(lit_str("jwks")) &&
            !field.eq(lit_str("requiredType")))
            return false;
    }
    return signing_.load(document.raw(policy_node)) &&
           signing_.required_type().eq(lit_str("JWT")) && signing_.keys().valid();
}

bool JwePolicy::load_key() {
    return path_len_ > 0 && key_.load({path_, path_len_});
}

bool JwePolicies::load(const Str* configs, i64 count) {
    if (policies_ || rows_ || count < 0 || count > kMaxPolicies || (count && !configs))
        return false;
    if (!count) return true;
    if (!arena_.init(4096)) return false;
    policies_ = reinterpret_cast<JwePolicy*>(arena_.alloc(sizeof(JwePolicy) * count));
    if (!policies_) {
        destroy();
        return false;
    }
    for (i64 i = 0; i < count; ++i) {
        ::new (&policies_[i]) JwePolicy();
        ++count_;
        if (!policies_[i].parse(configs[i]) || !policies_[i].load_key()) {
            destroy();
            return false;
        }
        void* storage = arena_.alloc(configs[i].len.value());
        if (!storage) {
            destroy();
            return false;
        }
        auto* bytes = reinterpret_cast<char*>(storage);
        __builtin_memcpy(bytes, configs[i].ptr, configs[i].len.value());
        configurations_[i] = {bytes, configs[i].len.value()};
    }
    rows_ = reinterpret_cast<Row*>(arena_.alloc(sizeof(Row) * kMaxShards));
    if (!rows_) {
        destroy();
        return false;
    }
    for (i64 i = 0; i < range_constant<kMaxShards>().value(); ++i) ::new (&rows_[i]) Row();
    return true;
}

bool JwePolicies::activate(i64 shard) {
    if (!count_) return true;
    if (!rows_ || shard < 0 || shard >= range_constant<kMaxShards>().value()) return false;
    auto& row = rows_[shard];
    if (row.attempted) return row.ready;
    row.attempted = true;
    for (i64 i = 0; i < count_; ++i) {
        if (!policies_[i].activate(row.cipher[i]) ||
            !row.signing[i].init(policies_[i].signing().keys())) {
            for (i64 j = 0; j <= i; ++j) {
                row.cipher[j].reset();
                row.signing[j].reset();
            }
            return false;
        }
    }
    row.ready = true;
    return true;
}

bool JwePolicies::verify(
    i64 shard, Str configuration, Str token, i64 now, char* subject, i64 capacity, i64* length) {
    if (!length) return false;
    *length = 0;
    if (!rows_ || shard < 0 || shard >= range_constant<kMaxShards>().value() || !rows_[shard].ready)
        return false;
    for (i64 i = 0; i < count_; ++i) {
        if (!configurations_[i].eq(configuration)) continue;
        return jwe_nested_identity(rows_[shard].cipher[i],
                                   rows_[shard].signing[i],
                                   token,
                                   policies_[i].signing().issuer(),
                                   policies_[i].signing().audience(),
                                   now,
                                   subject,
                                   capacity,
                                   length);
    }
    return false;
}

void JwePolicies::destroy() {
    if (rows_)
        for (i64 i = 0; i < range_constant<kMaxShards>().value(); ++i) rows_[i].~Row();
    for (i64 i = 0; i < count_; ++i) policies_[i].~JwePolicy();
    rows_ = nullptr;
    policies_ = nullptr;
    count_ = 0;
    arena_.destroy();
}
}  // namespace rut
