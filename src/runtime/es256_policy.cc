#include "rut/runtime/es256_policy.h"

#include "core/placement_new.h"
#include "rut/common/checked_arithmetic.h"
#include "rut/common/range_int.h"
#include "rut/common/shard_limits.h"
#include "rut/common/types.h"
#include "rut/runtime/json.h"
#include "rut/runtime/jwt_es256.h"
#include "safecpp/checked_index_range.h"
#include "safecpp/cstring_view.h"

namespace rut {
bool Es256Policy::load_jwks(
    Str jwks, Str issuer, Str audience, const Str* approved_ids, i64 count) {
    if (!import_jwks(jwks, issuer, audience, approved_ids, count)) return false;
    revoked_count = 0;
    require_jti = false;
    issued_after = 0;
    type_length = 0;
    remote_configuration = {};
    return true;
}

bool Es256Policy::import_jwks(
    Str jwks, Str issuer, Str audience, const Str* approved_ids, i64 count) {
    if (key_set.valid() || !issuer.ptr || issuer.len.value() == 0 ||
        issuer.len.value() > range_constant<kMaxName>().value() || !audience.ptr ||
        audience.len.value() == 0 || audience.len.value() > range_constant<kMaxName>().value())
        return false;
    if (!approved_ids || count <= 0 || count > Es256KeySet::kMaxKeys) return false;
    if (!key_set.load(jwks, approved_ids, count)) return false;
    char issuer_copy[kMaxName];
    char audience_copy[kMaxName];
    __builtin_memcpy(issuer_copy, issuer.ptr, issuer.len.to_u64());
    __builtin_memcpy(audience_copy, audience.ptr, audience.len.to_u64());
    __builtin_memcpy(issuer_bytes, issuer_copy, issuer.len.to_u64());
    __builtin_memcpy(audience_bytes, audience_copy, audience.len.to_u64());
    issuer_len = issuer.len.value();
    audience_len = audience.len.value();
    return true;
}

bool Es256Policy::load(Str configuration) {
    if (key_set.valid() || !configuration.ptr ||
        configuration.len.value() > range_constant<kMaxText>().value())
        return false;
    json::Document document;
    if (!document.parse(configuration) || document.nodes[0].kind != json::Kind::Object)
        return false;
    i64 jwks = json::kNone;
    i64 kids = json::kNone;
    u32 required = 0;
    revoked_count = 0;
    require_jti = false;
    issued_after = 0;
    type_length = 0;
    remote_configuration = {};
    for (auto n : document.children(0)) {
        json::Writer key{document.scratch};
        if (!document.string(document.nodes[n.index()].key, key)) return false;
        const Str kName{document.scratch, key.len};
        if (kName.eq(lit_str("jwks"))) {
            if (document.nodes[n.index()].kind != json::Kind::Object) return false;
            jwks = n.value();
            required |= 1u;
        } else if (kName.eq(lit_str("kids"))) {
            if (document.nodes[n.index()].kind != json::Kind::Array) return false;
            kids = n.value();
            required |= 2u;
        } else if (kName.eq(lit_str("issuer")) || kName.eq(lit_str("audience"))) {
            const bool kIssuer = kName.eq(lit_str("issuer"));
            json::Writer value{kIssuer ? issuer_bytes : audience_bytes, kMaxName};
            if (!document.string(n.value(), value) || !value.ok || value.len == 0) return false;
            (kIssuer ? issuer_len : audience_len) = value.len;
            required |= kIssuer ? 4u : 8u;
        } else if (kName.eq(lit_str("requiredType"))) {
            json::Writer value{type_bytes, sizeof(type_bytes)};
            if (!document.string(n.value(), value) || !value.ok || !value.len) return false;
            for (::safecpp::range_int<0> i; i < value.len; ++i)
                if (type_bytes[i.index()] < 0x21 || type_bytes[i.index()] > 0x7e) return false;
            type_length = value.len;
        } else if (kName.eq(lit_str("revokedJtis"))) {
            if (document.nodes[n.index()].kind != json::Kind::Array) return false;
            require_jti = true;
            for (auto entry : document.children(n.index())) {
                range_int<0, kMaxRevokedJtis> revoked_slot;
                if (!revoked_slot.try_set(revoked_count)) return false;
                json::Writer id{revoked_slot.at(revoked_jtis), kMaxJtiBytes};
                if (!document.string(entry.value(), id) || !id.ok || id.len == 0) return false;
                const Str kValue{revoked_slot.at(revoked_jtis), id.len};
                for (::safecpp::range_int<0> i; i < revoked_count; ++i)
                    if (kValue.eq({revoked_jtis[i.index()], revoked_lengths[i.index()]}))
                        return false;
                revoked_slot.at(revoked_lengths) = id.len;
                revoked_count = (revoked_slot + range_constant<1>()).value();
            }
        } else if (kName.eq(lit_str("remoteJwks"))) {
            if (!remote_configuration.load(document, n.value())) return false;
        } else if (kName.eq(lit_str("issuedAfter"))) {
            if (document.nodes[n.index()].kind != json::Kind::Number ||
                !json::integer(document.raw(n.value()), issued_after) || issued_after <= 0)
                return false;
        } else {
            return false;
        }
    }
    if (required != 15 || jwks == json::kNone || kids == json::kNone) return false;
    if (remote_configuration.discovery_path[0]) {
        safecpp::c_string_view discovery_issuer;
        if (!safecpp::c_string_view::try_from_array(remote_configuration.discovery_issuer,
                                                    &discovery_issuer) ||
            !issuer().eq({discovery_issuer.c_str(), discovery_issuer.size()}))
            return false;
    }
    char ids[Es256KeySet::kMaxKeys][Es256KeySet::kMaxKidBytes];
    Str approved[Es256KeySet::kMaxKeys];
    range_int<0, __int128_t{Es256KeySet::kMaxKeys} + 1> count;
    for (auto n : document.children(kids)) {
        range_int<0, Es256KeySet::kMaxKeys> slot;
        if (!slot.try_set(count.value())) return false;
        json::Writer id{slot.at(ids), Es256KeySet::kMaxKidBytes};
        if (!document.string(n.value(), id) || !id.ok || !id.len) return false;
        slot.at(approved) = {slot.at(ids), id.len};
        ++count;
    }
    // New-kid admission may start with no bootstrap keys; the authenticated
    // first refresh installs the initial verifier bank.
    if (count == 0) return remote_configuration.admit_new_kids;
    return import_jwks(document.raw(jwks), issuer(), audience(), approved, count.value());
}

bool Es256Policy::permits(json::Document& document) const {
    if ((!key_set.valid() && !remote_configuration.enabled()) || !document.valid ||
        document.nodes[0].kind != json::Kind::Object)
        return false;
    if (!require_jti && !issued_after) return true;
    bool has_jti = false;
    bool has_iat = false;
    for (auto n : document.children(0)) {
        json::Writer name{document.scratch};
        if (!document.string(document.nodes[n.index()].key, name)) return false;
        const Str kKey{document.scratch, name.len};
        if (require_jti && kKey.eq(lit_str("jti"))) {
            json::Writer id{document.other, kMaxJtiBytes};
            if (!document.string(n.value(), id) || !id.ok || !id.len) return false;
            const Str kValue{document.other, id.len};
            for (::safecpp::range_int<0> i; i < revoked_count; ++i)
                if (kValue.eq({revoked_jtis[i.index()], revoked_lengths[i.index()]})) return false;
            has_jti = true;
        } else if (issued_after && kKey.eq(lit_str("iat"))) {
            i64 issued = 0;
            if (document.nodes[n.index()].kind != json::Kind::Number ||
                !json::integer(document.raw(n.value()), issued) || issued <= issued_after)
                return false;
            has_iat = true;
        }
    }
    return (!require_jti || has_jti) && (!issued_after || has_iat);
}

Es256Policy::Refresh Es256Policy::prepare_refresh(Str jwks, Es256KeySet& output) const {
    if (output.valid() || (!key_set.valid() && !remote_configuration.admit_new_kids))
        return Refresh::Invalid;
    json::Document document;
    if (!document.parse(jwks) || document.nodes[0].kind != json::Kind::Object)
        return Refresh::Invalid;
    i64 entries = json::kNone;
    for (auto n : document.children(0)) {
        json::Writer key{document.scratch};
        if (!document.string(document.nodes[n.index()].key, key)) return Refresh::Invalid;
        if (Str{document.scratch, key.len}.eq(lit_str("keys"))) entries = n.value();
    }
    if (entries == json::kNone || document.nodes[entries].kind != json::Kind::Array)
        return Refresh::Invalid;
    char ids[Es256KeySet::kMaxKeys][Es256KeySet::kMaxKidBytes];
    i64 lengths[Es256KeySet::kMaxKeys];
    Str approved[Es256KeySet::kMaxKeys];
    range_int<0, __int128_t{Es256KeySet::kMaxKeys} + 1> count, selected;
    const auto append_approved = [&](Str id) {
        range_int<0, Es256KeySet::kMaxKeys> slot;
        if (!slot.try_set(selected.value())) return false;
        slot.at(approved) = id;
        ++selected;
        return true;
    };
    const auto member_equals = [&](i64 member, const char* expected) {
        if (member == json::kNone) return false;
        json::Writer value{document.other};
        if (!document.string(member, value)) return false;
        return Str{document.other, value.len}.eq({expected, __builtin_strlen(expected)});
    };
    for (auto n : document.children(entries)) {
        range_int<0, Es256KeySet::kMaxKeys> slot;
        if (!slot.try_set(count.value()) || document.nodes[n.index()].kind != json::Kind::Object)
            return Refresh::Invalid;
        i64 kid = json::kNone;
        i64 kty = json::kNone;
        i64 alg = json::kNone;
        for (auto member : document.children(n.index())) {
            json::Writer name{document.scratch};
            if (!document.string(document.nodes[member.index()].key, name)) return Refresh::Invalid;
            const Str kKey{document.scratch, name.len};
            if (kKey.eq(lit_str("kid")))
                kid = member.value();
            else if (kKey.eq(lit_str("kty")))
                kty = member.value();
            else if (kKey.eq(lit_str("alg")))
                alg = member.value();
        }
        if (kid == json::kNone) return Refresh::Invalid;
        json::Writer id{slot.at(ids), sizeof(slot.at(ids))};
        if (!document.string(kid, id) || !id.ok || !id.len) return Refresh::Invalid;
        const Str kValue{slot.at(ids), id.len};
        for (::safecpp::range_int<0> i; i < count.value(); ++i)
            if (kValue.eq({ids[i.index()], lengths[i.index()]})) return Refresh::Invalid;
        const Str kId{slot.at(ids), id.len};
        slot.at(lengths) = id.len;
        ++count;
        if (remote_configuration.admit_new_kids) {
            // The authenticated set defines the trusted inventory. Other
            // algorithms in the same provider set are ignored, not admitted.
            if (member_equals(kty, "EC") && member_equals(alg, "ES256"))
                if (!append_approved(kId)) return Refresh::Invalid;
        } else {
            for (::safecpp::range_int<0> i; i < key_set.size(); ++i) {
                if (kValue.eq(key_set.kid_at(i.value())))
                    if (!append_approved(key_set.kid_at(i.value()))) return Refresh::Invalid;
            }
        }
    }
    if (selected == 0) return Refresh::Empty;
    return output.load(jwks, approved, selected.value()) ? Refresh::Ready : Refresh::Invalid;
}

bool Es256Policies::load(const Str* configuration_values, u32 configuration_count) {
    if (policies || rows || configuration_count > kMaxPolicies ||
        (configuration_count && !configuration_values))
        return false;
    if (!configuration_count) return true;
    if (!arena.init(4096)) return false;
    const auto policy_bytes = range_int{configuration_count}.scaled_by<sizeof(Es256Policy)>();
    policies = reinterpret_cast<Es256Policy*>(arena.alloc(policy_bytes));
    if (!policies) {
        destroy();
        return false;
    }
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < configuration_count; ++i) {
        ::new (&policies[i.index()]) Es256Policy();
        range_int<0, kMaxPolicies> slot;
        if (!slot.try_set(i.to<unsigned>())) {
            destroy();
            return false;
        }
        count = (slot + range_constant<1>()).to<decltype(count)>();
        if (!policies[i.index()].load(configuration_values[i.index()])) {
            destroy();
            return false;
        }
        void* storage = arena.alloc(configuration_values[i.index()].len.value());
        if (!storage) {
            destroy();
            return false;
        }
        auto* bytes = ::new (storage) char[configuration_values[i.index()].len.to_u64()];
        __builtin_memcpy(bytes,
                         configuration_values[i.index()].ptr,
                         configuration_values[i.index()].len.to_u64());
        configurations[i.index()] = {bytes, configuration_values[i.index()].len.value()};
    }
    rows =
        reinterpret_cast<Row*>(arena.alloc(range_constant<kMaxShards>().scaled_by<sizeof(Row)>()));
    if (!rows) {
        destroy();
        return false;
    }
    for (::safecpp::range_int<0, __int128_t{kMaxShards} + 1> i; i < kMaxShards; ++i)
        ::new (&rows[i.index()]) Row();
    for (::safecpp::range_int<0, __int128_t{kMaxShards} + 1> shard; shard < kMaxShards; ++shard) {
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < count; ++i) {
            if (!policies[i.index()].remote().enabled()) continue;
            void* storage = arena.alloc(sizeof(RemoteRow));
            if (!storage) {
                destroy();
                return false;
            }
            rows[shard.index()].remote[i.index()] = ::new (storage) RemoteRow();
        }
    }
    return true;
}

bool Es256Policies::activate(u32 shard) {
    if (!count) return true;
    range_int<0, __int128_t{kMaxPolicies} + 1> active_count;
    if (!rows || shard >= kMaxShards || !active_count.try_set(count)) return false;
    auto& row = rows[shard];
    if (row.attempted) return row.ready;
    row.attempted = true;
    const auto rollback_verifiers = [&](range_int<0, __int128_t{kMaxPolicies} + 1> limit) {
        for (range_int<0, __int128_t{kMaxPolicies} + 1> j; j < limit.value(); ++j) {
            range_int<0, kMaxPolicies> reset_slot;
            if (!reset_slot.try_set(j.value())) break;
            reset_slot.at(row.verifiers).reset();
        }
    };
    for (range_int<0, __int128_t{kMaxPolicies} + 1> i; i < active_count.value(); ++i) {
        range_int<0, kMaxPolicies> slot;
        if (!slot.try_set(i.value())) {
            rollback_verifiers(active_count);
            return false;
        }
        // New-kid admission may publish an empty bootstrap bank until the
        // authenticated first refresh installs keys.
        if (policies[slot.index()].keys().valid() &&
            !slot.at(row.verifiers).init(policies[slot.index()].keys())) {
            rollback_verifiers(slot + range_constant<1>());
            return false;
        }
    }
    for (range_int<0, __int128_t{kMaxPolicies} + 1> i; i < active_count.value(); ++i) {
        range_int<0, kMaxPolicies> slot;
        if (!slot.try_set(i.value()) ||
            (slot.at(row.remote) &&
             !slot.at(row.remote)->fetch.init(policies[slot.index()].remote()))) {
            rollback_verifiers(active_count);
            cancel(shard);
            return false;
        }
    }
    row.ready = true;
    return true;
}

[[nodiscard]] bool Es256Policies::verify(u32 shard,
                                         Str configuration,
                                         json::Document& document,
                                         Str token,
                                         i64 now,
                                         char* payload,
                                         i64 capacity,
                                         i64* length,
                                         u64 monotonic_ms) {
    if (!length) return false;
    *length = 0;
    document.valid = false;
    document.count = 0;
    document.source = {};
    if (!rows || shard >= kMaxShards || !rows[shard].ready) return false;
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < count; ++i) {
        if (!configurations[i.index()].eq(configuration)) continue;
        auto& row = rows[shard];
        Es256VerifierSet* verifiers = &row.verifiers[i.index()];
        if (auto* remote = row.remote[i.index()]) {
            if (monotonic_ms == ~u64{0}) monotonic_ms = jwt_monotonic_ms();
            u64 age = 0;
            if (!monotonic_ms || !remote->last_success || remote->empty ||
                monotonic_ms < remote->last_success ||
                sub_overflow(monotonic_ms, remote->last_success, &age) ||
                age >= range_int{policies[i.index()].remote().max_age_seconds}
                           .scaled_by<1000>()
                           .to_u64())
                return false;
            if (remote->use_alternate) verifiers = &remote->alternate;
        }
        Str kid{};
        if (jwt_es256_validate_set(*verifiers,
                                   document,
                                   token,
                                   policies[i.index()].issuer(),
                                   policies[i.index()].audience(),
                                   now,
                                   payload,
                                   capacity,
                                   length,
                                   kid,
                                   policies[i.index()].required_type()) &&
            policies[i.index()].permits(document))
            return true;
        *length = 0;
        document.valid = false;
        document.count = 0;
        document.source = {};
        return false;
    }
    return false;
}

void Es256Policies::maintain(u32 shard, u64 monotonic_ms) {
    if (!rows || shard >= kMaxShards || !rows[shard].ready) return;
    auto& row = rows[shard];
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < count; ++i) {
        auto* remote = row.remote[i.index()];
        if (!remote) continue;
        if (monotonic_ms == ~u64{0}) monotonic_ms = jwt_monotonic_ms();
        const auto& policy = policies[i.index()].remote();
        if (!jwks_observe_time(remote->last_maintenance, monotonic_ms)) {
            remote->fetch.cancel();
            remote->last_success = 0;
            remote->next_attempt = 0;
            remote->retry.reset();
            remote->validator.clear();
            continue;
        }
        if (!jwks_cache_fresh(monotonic_ms, remote->last_success, policy.max_age_seconds))
            remote->validator.clear();
        if (remote->fetch.state() != HttpsFetch::State::Busy) {
            if (monotonic_ms < remote->next_attempt) continue;
            decltype(policy.timeout_seconds) timeout_ms = 0;
            if (!range_int{policy.timeout_seconds}.scaled_by<1000>().to(&timeout_ms) ||
                !remote->fetch.start(
                    monotonic_ms,
                    timeout_ms,
                    policy.conditional_requests ? &remote->validator : nullptr,
                    jwks_refresh_deadline(remote->last_success, policy.max_age_seconds))) {
                remote->next_attempt =
                    jwks_refresh_deadline(monotonic_ms, remote->retry.failure(policy));
                remote->fetch.finish_attempt();
                continue;
            }
        }
        remote->fetch.advance(monotonic_ms);
        if (remote->fetch.state() == HttpsFetch::State::Busy) continue;
        bool succeeded = false;
        if (remote->fetch.state() == HttpsFetch::State::Done && remote->fetch.not_modified()) {
            if (remote->validator.tag[0] &&
                jwks_cache_fresh(monotonic_ms, remote->last_success, policy.max_age_seconds)) {
                remote->last_success = monotonic_ms;
                succeeded = true;
            } else {
                remote->validator.clear();
            }
        } else if (remote->fetch.state() == HttpsFetch::State::Done) {
            Es256KeySet keys;
            const auto kPrepared = policies[i.index()].prepare_refresh(remote->fetch.body(), keys);
            if (kPrepared != Es256Policy::Refresh::Invalid &&
                !(policy.require_non_empty_keys && kPrepared == Es256Policy::Refresh::Empty)) {
                auto& candidate =
                    remote->use_alternate ? row.verifiers[i.index()] : remote->alternate;
                candidate.reset();
                if (kPrepared == Es256Policy::Refresh::Empty || candidate.init(keys)) {
                    // This maintenance callback runs between handler batches on the
                    // same shard. Verification retains no key/verifier views.
                    auto& previous =
                        remote->use_alternate ? remote->alternate : row.verifiers[i.index()];
                    previous.reset();
                    remote->use_alternate = !remote->use_alternate;
                    remote->empty = kPrepared == Es256Policy::Refresh::Empty;
                    remote->last_success = monotonic_ms;
                    remote->validator = remote->fetch.validator();
                    succeeded = true;
                }
            }
        }
        u32 delay = policy.refresh_seconds;
        if (succeeded)
            remote->retry.reset();
        else
            delay = remote->retry.failure(policy, remote->fetch.retry_after_seconds());
        remote->next_attempt = jwks_refresh_deadline(monotonic_ms, delay);
        // Release the borrowed body only after key import/activation completes.
        remote->fetch.finish_attempt();
    }
}

void Es256Policies::cancel(u32 shard) {
    if (!rows || shard >= kMaxShards) return;
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < count; ++i) {
        if (rows[shard].remote[i.index()]) {
            rows[shard].remote[i.index()]->fetch.cancel();
            rows[shard].remote[i.index()]->retry.reset();
            rows[shard].remote[i.index()]->validator.clear();
        }
    }
}

bool Es256Policies::fetch_busy(u32 shard) const {
    if (!rows || shard >= kMaxShards || !rows[shard].ready) return false;
    const auto& row = rows[shard];
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < count; ++i)
        if (row.remote[i.index()] &&
            row.remote[i.index()]->fetch.state() == HttpsFetch::State::Busy)
            return true;
    return false;
}

void Es256Policies::destroy() {
    if (rows) {
        for (::safecpp::range_int<0, __int128_t{kMaxShards} + 1> i; i < kMaxShards; ++i) {
            for (::safecpp::range_int<0, UINT32_MAX + 1LL> j; j < count; ++j)
                if (rows[i.index()].remote[j.index()])
                    rows[i.index()].remote[j.index()]->~RemoteRow();
            rows[i.index()].~Row();
        }
    }
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < count; ++i)
        policies[i.index()].~Es256Policy();
    rows = nullptr;
    policies = nullptr;
    count = 0;
    arena.destroy();
}
}  // namespace rut
