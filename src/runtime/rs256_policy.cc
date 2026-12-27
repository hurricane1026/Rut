#include "rut/runtime/rs256_policy.h"

#include "core/placement_new.h"
#include "rut/common/checked_arithmetic.h"
#include "rut/common/range_int.h"
#include "rut/common/shard_limits.h"
#include "rut/common/types.h"
#include "rut/runtime/crypto_c.h"
#include "rut/runtime/json.h"
#include "rut/runtime/jwt_rs256.h"
#include "safecpp/checked_index_range.h"
#include "safecpp/cstring_view.h"

namespace rut {
namespace {
[[nodiscard]] bool try_crypto_length(i64 length, u32* out) {
    range_int<0, __int128_t{UINT32_MAX} + 1> checked;
    return checked.try_set(length) && checked.to(out);
}
}  // namespace

bool Rs256Policy::load_jwks(
    Str jwks, Str issuer, Str audience, const Str* approved_ids, u32 count) {
    if (!import_jwks(jwks, issuer, audience, approved_ids, count)) return false;
    revoked_count_ = 0;
    require_jti_ = false;
    issued_after_ = 0;
    type_length = 0;
    remote_ = {};
    return true;
}

bool Rs256Policy::import_jwks(
    Str jwks, Str issuer, Str audience, const Str* approved_ids, u32 count) {
    if (keys_.valid() || !issuer.ptr || issuer.len.value() <= 0 ||
        issuer.len.value() > range_constant<kMaxName>().value() || !audience.ptr ||
        audience.len.value() <= 0 || audience.len.value() > range_constant<kMaxName>().value())
        return false;
    u32 jwks_len = 0;
    if (!try_crypto_length(jwks.len.value(), &jwks_len) || (jwks_len != 0 && jwks.ptr == nullptr) ||
        !approved_ids || count == 0 || count > Rs256KeySet::kMaxKeys)
        return false;
    rut_crypto_span_v1 ids[Rs256KeySet::kMaxKeys]{};
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < count; ++i) {
        u32 length;
        length = 0;
        if (!try_crypto_length(approved_ids[i.index()].len.value(), &length) ||
            (length != 0 && approved_ids[i.index()].ptr == nullptr))
            return false;
        ids[i.index()] = {reinterpret_cast<const uint8_t*>(approved_ids[i.index()].ptr), length};
    }
    if (!rut_crypto_rsa_key_set_load_v1(reinterpret_cast<rut_crypto_rsa_key_set_v1*>(&keys_),
                                        reinterpret_cast<const uint8_t*>(jwks.ptr),
                                        jwks_len,
                                        ids,
                                        count))
        return false;
    char issuer_copy[kMaxName];
    char audience_copy[kMaxName];
    __builtin_memcpy(issuer_copy, issuer.ptr, issuer.len.to_u64());
    __builtin_memcpy(audience_copy, audience.ptr, audience.len.to_u64());
    __builtin_memcpy(issuer_, issuer_copy, issuer.len.to_u64());
    __builtin_memcpy(audience_, audience_copy, audience.len.to_u64());
    issuer_len_ = issuer.len.value();
    audience_len_ = audience.len.value();
    return true;
}

bool Rs256Policy::load(Str configuration) {
    if (keys_.valid() || !configuration.ptr || configuration.len.value() <= 0 ||
        configuration.len.value() > range_constant<kMaxText>().value())
        return false;
    json::Document document;
    if (!document.parse(configuration) || document.nodes[0].kind != json::Kind::Object)
        return false;
    i64 jwks = json::kNone;
    i64 kids = json::kNone;
    u32 required = 0;
    revoked_count_ = 0;
    require_jti_ = false;
    issued_after_ = 0;
    type_length = 0;
    remote_ = {};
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
            json::Writer value{kIssuer ? issuer_ : audience_, kMaxName};
            if (!document.string(n.value(), value) || !value.ok || value.len == 0) return false;
            (kIssuer ? issuer_len_ : audience_len_) = value.len;
            required |= kIssuer ? 4u : 8u;
        } else if (kName.eq(lit_str("requiredType"))) {
            json::Writer value{type_bytes, sizeof(type_bytes)};
            if (!document.string(n.value(), value) || !value.ok || !value.len) return false;
            for (::safecpp::range_int<0> i; i < value.len; ++i)
                if (type_bytes[i.index()] < 0x21 || type_bytes[i.index()] > 0x7e) return false;
            type_length = value.len;
        } else if (kName.eq(lit_str("revokedJtis"))) {
            if (document.nodes[n.index()].kind != json::Kind::Array) return false;
            require_jti_ = true;
            for (auto entry : document.children(n.index())) {
                range_int<0, kMaxRevokedJtis> revoked_slot;
                if (!revoked_slot.try_set(revoked_count_)) return false;
                json::Writer id{revoked_slot.at(revoked_jtis_), kMaxJtiBytes};
                if (!document.string(entry.value(), id) || !id.ok || id.len == 0) return false;
                const Str kValue{revoked_slot.at(revoked_jtis_), id.len};
                for (::safecpp::range_int<0> i; i < revoked_count_; ++i)
                    if (kValue.eq({revoked_jtis_[i.index()], revoked_lengths_[i.index()]}))
                        return false;
                revoked_slot.at(revoked_lengths_) = id.len;
                revoked_count_ = (revoked_slot + range_constant<1>()).value();
            }
        } else if (kName.eq(lit_str("remoteJwks"))) {
            if (!remote_.load(document, n.value())) return false;
        } else if (kName.eq(lit_str("issuedAfter"))) {
            if (document.nodes[n.index()].kind != json::Kind::Number ||
                !json::integer(document.raw(n.value()), issued_after_) || issued_after_ <= 0)
                return false;
        } else {
            return false;
        }
    }
    if (required != 15 || jwks == json::kNone || kids == json::kNone) return false;
    if (remote_.discovery_path[0]) {
        safecpp::c_string_view discovery_issuer;
        if (!safecpp::c_string_view::try_from_array(remote_.discovery_issuer, &discovery_issuer) ||
            !issuer().eq({discovery_issuer.c_str(), discovery_issuer.size()}))
            return false;
    }
    char ids[Rs256KeySet::kMaxKeys][Rs256KeySet::kMaxKidBytes];
    Str approved[Rs256KeySet::kMaxKeys];
    range_int<0, __int128_t{Rs256KeySet::kMaxKeys} + 1> count;
    for (auto n : document.children(kids)) {
        range_int<0, Rs256KeySet::kMaxKeys> slot;
        if (!slot.try_set(count.value())) return false;
        json::Writer id{slot.at(ids), Rs256KeySet::kMaxKidBytes};
        if (!document.string(n.value(), id) || !id.ok || !id.len) return false;
        slot.at(approved) = {slot.at(ids), id.len};
        ++count;
    }
    // New-kid admission may start with no bootstrap keys; the authenticated
    // first refresh installs the initial verifier bank.
    if (count == 0) return remote_.admit_new_kids;
    u32 physical_count;
    physical_count = 0;
    if (!range_int{count}.to(&physical_count)) return false;
    return import_jwks(document.raw(jwks), issuer(), audience(), approved, physical_count);
}

bool Rs256Policy::permits(json::Document& document) const {
    if ((!keys_.valid() && !remote_.enabled()) || !document.valid ||
        document.nodes[0].kind != json::Kind::Object)
        return false;
    if (!require_jti_ && !issued_after_) return true;
    bool has_jti = false;
    bool has_iat = false;
    for (auto n : document.children(0)) {
        json::Writer name{document.scratch};
        if (!document.string(document.nodes[n.index()].key, name)) return false;
        const Str kKey{document.scratch, name.len};
        if (require_jti_ && kKey.eq(lit_str("jti"))) {
            json::Writer id{document.other, kMaxJtiBytes};
            if (!document.string(n.value(), id) || !id.ok || !id.len) return false;
            const Str kValue{document.other, id.len};
            for (::safecpp::range_int<0> i; i < revoked_count_; ++i)
                if (kValue.eq({revoked_jtis_[i.index()], revoked_lengths_[i.index()]}))
                    return false;
            has_jti = true;
        } else if (issued_after_ && kKey.eq(lit_str("iat"))) {
            i64 issued = 0;
            if (document.nodes[n.index()].kind != json::Kind::Number ||
                !json::integer(document.raw(n.value()), issued) || issued <= issued_after_)
                return false;
            has_iat = true;
        }
    }
    return (!require_jti_ || has_jti) && (!issued_after_ || has_iat);
}

Rs256Policy::Refresh Rs256Policy::prepare_refresh(Str jwks, Rs256KeySet& output) const {
    if (output.valid() || (!keys_.valid() && !remote_.admit_new_kids)) return Refresh::Invalid;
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
    char ids[Rs256KeySet::kMaxKeys][Rs256KeySet::kMaxKidBytes];
    i64 lengths[Rs256KeySet::kMaxKeys];
    Str approved[Rs256KeySet::kMaxKeys];
    range_int<0, __int128_t{Rs256KeySet::kMaxKeys} + 1> count, selected;
    const auto append_approved = [&](Str id) {
        range_int<0, Rs256KeySet::kMaxKeys> slot;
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
        range_int<0, Rs256KeySet::kMaxKeys> slot;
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
        if (remote_.admit_new_kids) {
            // The authenticated set defines the trusted inventory. Other
            // algorithms in the same provider set are ignored, not admitted.
            if (member_equals(kty, "RSA") && member_equals(alg, "RS256"))
                if (!append_approved(kId)) return Refresh::Invalid;
        } else {
            for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < keys_.size(); ++i) {
                if (kValue.eq(keys_.kid_at(i.to<unsigned>())))
                    if (!append_approved(keys_.kid_at(i.to<unsigned>()))) return Refresh::Invalid;
            }
        }
    }
    if (selected == 0) return Refresh::Empty;
    u32 physical_selected;
    physical_selected = 0;
    if (!range_int{selected}.to(&physical_selected)) return Refresh::Invalid;
    return output.load(jwks, approved, physical_selected) ? Refresh::Ready : Refresh::Invalid;
}

bool Rs256Policies::load(const Str* configurations, u32 count) {
    if (policies_ || rows_ || count > kMaxPolicies || (count && !configurations)) return false;
    if (!count) return true;
    if (!arena_.init(4096)) return false;
    const auto policy_bytes = range_int{count}.scaled_by<sizeof(Rs256Policy)>();
    policies_ = reinterpret_cast<Rs256Policy*>(arena_.alloc(policy_bytes));
    if (!policies_) {
        destroy();
        return false;
    }
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < count; ++i) {
        ::new (&policies_[i.index()]) Rs256Policy();
        range_int<0, kMaxPolicies> slot;
        if (!slot.try_set(i.to<unsigned>())) {
            destroy();
            return false;
        }
        count_ = (slot + range_constant<1>()).to<decltype(count_)>();
        if (!policies_[i.index()].load(configurations[i.index()])) {
            destroy();
            return false;
        }
        void* storage = arena_.alloc(configurations[i.index()].len.value());
        if (!storage) {
            destroy();
            return false;
        }
        auto* bytes = ::new (storage) char[configurations[i.index()].len.to_u64()];
        __builtin_memcpy(
            bytes, configurations[i.index()].ptr, configurations[i.index()].len.to_u64());
        configurations_[i.index()] = {bytes, configurations[i.index()].len.value()};
    }
    rows_ =
        reinterpret_cast<Row*>(arena_.alloc(range_constant<kMaxShards>().scaled_by<sizeof(Row)>()));
    if (!rows_) {
        destroy();
        return false;
    }
    for (::safecpp::range_int<0, __int128_t{kMaxShards} + 1> i; i < kMaxShards; ++i)
        ::new (&rows_[i.index()]) Row();
    for (::safecpp::range_int<0, __int128_t{kMaxShards} + 1> shard; shard < kMaxShards; ++shard) {
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < count_; ++i) {
            if (!policies_[i.index()].remote().enabled()) continue;
            void* storage = arena_.alloc(sizeof(RemoteRow));
            if (!storage) {
                destroy();
                return false;
            }
            rows_[shard.index()].remote[i.index()] = ::new (storage) RemoteRow();
        }
    }
    return true;
}

bool Rs256Policies::activate(u32 shard) {
    if (!count_) return true;
    range_int<0, __int128_t{kMaxPolicies} + 1> active_count;
    if (!rows_ || shard >= kMaxShards || !active_count.try_set(count_)) return false;
    auto& row = rows_[shard];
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
        if (policies_[slot.index()].keys().valid() &&
            !slot.at(row.verifiers).init(policies_[slot.index()].keys())) {
            rollback_verifiers(slot + range_constant<1>());
            return false;
        }
    }
    for (range_int<0, __int128_t{kMaxPolicies} + 1> i; i < active_count.value(); ++i) {
        range_int<0, kMaxPolicies> slot;
        if (!slot.try_set(i.value()) ||
            (slot.at(row.remote) &&
             !slot.at(row.remote)->fetch.init(policies_[slot.index()].remote()))) {
            rollback_verifiers(active_count);
            cancel(shard);
            return false;
        }
    }
    row.ready = true;
    return true;
}

bool Rs256Policies::allows_reissue(Str configuration) const {
    if (!policies_) return false;
    for (::safecpp::range_int<0> i; i < range_int{count_}.value(); ++i)
        if (configurations_[i.index()].eq(configuration))
            return policies_[i.index()].required_type().len.value() > 0;
    return false;
}

[[nodiscard]] bool Rs256Policies::verify(u32 shard,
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
    if (!rows_ || shard >= kMaxShards || !rows_[shard].ready) return false;
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < count_; ++i) {
        if (!configurations_[i.index()].eq(configuration)) continue;
        auto& row = rows_[shard];
        Rs256VerifierSet* verifiers = &row.verifiers[i.index()];
        if (auto* remote = row.remote[i.index()]) {
            if (monotonic_ms == ~u64{0}) monotonic_ms = jwt_monotonic_ms();
            u64 age = 0;
            if (!monotonic_ms || !remote->last_success || remote->empty ||
                monotonic_ms < remote->last_success ||
                sub_overflow(monotonic_ms, remote->last_success, &age) ||
                age >= range_int{policies_[i.index()].remote().max_age_seconds}
                           .scaled_by<1000>()
                           .to_u64())
                return false;
            if (remote->use_alternate) verifiers = &remote->alternate;
        }
        Str kid{};
        if (jwt_rs256_validate_set(*verifiers,
                                   document,
                                   token,
                                   policies_[i.index()].issuer(),
                                   policies_[i.index()].audience(),
                                   now,
                                   payload,
                                   capacity,
                                   length,
                                   kid,
                                   policies_[i.index()].required_type()) &&
            policies_[i.index()].permits(document))
            return true;
        *length = 0;
        document.valid = false;
        document.count = 0;
        document.source = {};
        return false;
    }
    return false;
}

void Rs256Policies::maintain(u32 shard, u64 monotonic_ms) {
    if (!rows_ || shard >= kMaxShards || !rows_[shard].ready) return;
    auto& row = rows_[shard];
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < count_; ++i) {
        auto* remote = row.remote[i.index()];
        if (!remote) continue;
        if (monotonic_ms == ~u64{0}) monotonic_ms = jwt_monotonic_ms();
        const auto& policy = policies_[i.index()].remote();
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
            Rs256KeySet keys;
            const auto kPrepared = policies_[i.index()].prepare_refresh(remote->fetch.body(), keys);
            if (kPrepared != Rs256Policy::Refresh::Invalid &&
                !(policy.require_non_empty_keys && kPrepared == Rs256Policy::Refresh::Empty)) {
                auto& candidate =
                    remote->use_alternate ? row.verifiers[i.index()] : remote->alternate;
                candidate.reset();
                if (kPrepared == Rs256Policy::Refresh::Empty || candidate.init(keys)) {
                    // This maintenance callback runs between handler batches on the
                    // same shard. Verification retains no key/verifier views.
                    auto& previous =
                        remote->use_alternate ? remote->alternate : row.verifiers[i.index()];
                    previous.reset();
                    remote->use_alternate = !remote->use_alternate;
                    remote->empty = kPrepared == Rs256Policy::Refresh::Empty;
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

void Rs256Policies::cancel(u32 shard) {
    if (!rows_ || shard >= kMaxShards) return;
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < count_; ++i) {
        if (rows_[shard].remote[i.index()]) {
            rows_[shard].remote[i.index()]->fetch.cancel();
            rows_[shard].remote[i.index()]->retry.reset();
            rows_[shard].remote[i.index()]->validator.clear();
        }
    }
}

bool Rs256Policies::fetch_busy(u32 shard) const {
    if (!rows_ || shard >= kMaxShards || !rows_[shard].ready) return false;
    const auto& row = rows_[shard];
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < count_; ++i)
        if (row.remote[i.index()] &&
            row.remote[i.index()]->fetch.state() == HttpsFetch::State::Busy)
            return true;
    return false;
}

void Rs256Policies::destroy() {
    if (rows_) {
        for (::safecpp::range_int<0, __int128_t{kMaxShards} + 1> i; i < kMaxShards; ++i) {
            for (::safecpp::range_int<0, UINT32_MAX + 1LL> j; j < count_; ++j)
                if (rows_[i.index()].remote[j.index()])
                    rows_[i.index()].remote[j.index()]->~RemoteRow();
            rows_[i.index()].~Row();
        }
    }
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < count_; ++i)
        policies_[i.index()].~Rs256Policy();
    rows_ = nullptr;
    policies_ = nullptr;
    count_ = 0;
    arena_.destroy();
}
}  // namespace rut
