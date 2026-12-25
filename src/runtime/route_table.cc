#include "rut/runtime/route_table.h"

#include "core/expected.h"
#include "rut/common/byte_span.h"
#include "rut/common/checked_index_range.h"
#include "rut/common/failure_policy.h"
#include "rut/common/forward_policy_head_mode.h"
#include "rut/common/forward_preflight.h"
#include "rut/common/forward_target_transform.h"
#include "rut/common/http_header_validation.h"
#include "rut/common/range_int.h"
#include "rut/common/rate_limit_key_spec.h"
#include "rut/common/redirect_policy.h"
#include "rut/common/response_policy.h"
#include "rut/common/route_host.h"
#include "rut/common/strict_local_response.h"
#include "rut/common/types.h"
#include "rut/common/upstream_health.h"
#include "rut/jit/handler_abi.h"
#include "rut/runtime/error.h"
#include "rut/runtime/es256_policy.h"
#include "rut/runtime/http_cache.h"
#include "rut/runtime/lru_table.h"
#include "rut/runtime/route_method.h"
#include "rut/runtime/route_params.h"
#include "rut/runtime/route_select.h"
#include "rut/runtime/route_trie.h"
#include "rut/runtime/rs256_policy.h"
#include "rut/runtime/slice_pool.h"
#include "rut/runtime/ws_handshake.h"
#include "rut/runtime/ws_terminate.h"
#include <atomic>

#include <errno.h>
#include <stdint.h>

namespace rut {

namespace {
// Preserve forward copy order when policy fields reference the destination pool.
template <__int128_t End>
void copy_policy_bytes(char* destination, const char* source, range_int<0, End> length) {
    if (length == 0) return;
    const auto* end = source + length.index();
    for (; source != end; ++source) {
        *destination = *source;
        ++destination;
    }
}

// Preflight every field before touching a policy record or its byte pool.
template <i64 Capacity, i64 Fields>
struct PolicyBytePlan {
    static_assert(Fields > 0);
    using Offset = range_int<0, __int128_t{Capacity} + 1>;
    Offset offsets[Fields], lengths[Fields], end;

    [[nodiscard]] bool prepare(Offset used, const Str (&fields)[Fields]) {
        end = used;
        range_int<0, Fields> i;
        while (true) {
            i.at(offsets) = end;
            if (!i.at(lengths).try_set(i.at(fields).len.value()) ||
                !end.try_set((end + i.at(lengths)).value()))
                return false;
            if (!i.try_set((i + range_constant<1>()).value())) break;
        }
        return true;
    }

    template <bool BulkCopy>
    void copy(char (&pool)[Capacity],
              const Str (&fields)[Fields],
              Str* const (&destinations)[Fields]) const {
        range_int<0, Fields> i;
        while (true) {
            const auto length = i.at(lengths);
            const auto offset = i.at(offsets);
            char* out;
            if (length > 0) {
                range_int<0, Capacity> slot;
                if (!slot.try_set(offset.value()))
                    RUT_TRAP("Policy byte copy start outside prepared pool");
                out = pool + slot.index();
                if constexpr (BulkCopy) {
                    __builtin_memcpy(out, i.at(fields).ptr, length.to_u64());
                } else {
                    copy_policy_bytes(out, i.at(fields).ptr, length);
                }
            } else {
                out = pool + offset.index();
            }
            *i.at(destinations) = {out, length.value()};
            if (!i.try_set((i + range_constant<1>()).value())) break;
        }
    }
};

// Keep the original forward-copy and failure observations for route paths.
[[nodiscard]] bool copy_route_path(const char* source, RouteEntry& destination) {
    range_int<0, sizeof(RouteEntry::path)> length;
    constexpr auto kLast = range_constant<sizeof(RouteEntry::path) - 1>();
    while (length < kLast.value() && source[length.index()]) {
        length.at(destination.path) = source[length.index()];
        if (!length.try_set_at_most(length + range_constant<1>(), kLast)) return false;
    }
    if (source[length.index()] != '\0') return false;
    length.at(destination.path) = '\0';
    destination.path_len = length.to<decltype(RouteEntry::path_len)>();
    return true;
}

bool allocate_timer_generation(i64& generation) {
    static std::atomic<i64> last_generation{0};
    i64 previous = last_generation.load(std::memory_order_relaxed);
    do {
        range_int<0, INT64_MAX> current;
        if (!current.try_set(previous)) return false;
        generation = (current + range_constant<1>()).to<i64>();
    } while (
        !last_generation.compare_exchange_weak(previous, generation, std::memory_order_relaxed));
    return true;
}
}  // namespace

[[nodiscard]] bool RouteConfig::add_timer(const char* name,
                                          i64 name_len,
                                          NativeTimerInterval interval_ms,
                                          jit::HandlerFn fn,
                                          NativeTimerShard shard,
                                          bool one_shot) {
    range_int<1, sizeof(TimerEntry::name)> bounded_name;
    range_int<0, kMaxTimers> slot;
    if (!slot.try_set(timer_count) || !name || !bounded_name.try_set(name_len) || fn == nullptr ||
        (interval_ms == 0 && one_shot))
        return false;
    const Str requested{name, bounded_name};
    range_int<0, kMaxTimers> i;
    while (i < slot.value()) {
        const auto& existing = i.at(timers);
        if (Str{existing.name, existing.name_len}.eq(requested)) return false;
        if (!i.try_set_at_most(i + range_constant<1>(), slot)) return false;
    }
    if (timer_count == 0) {
        if (!allocate_timer_generation(timer_generation)) return false;
    }
    TimerEntry& t = slot.at(timers);
    range_int<0, sizeof(TimerEntry::name)> c;
    while (c < bounded_name.value()) {
        c.at(t.name) = name[c.index()];
        if (!c.try_set_at_most(c + range_constant<1>(), bounded_name)) return false;
    }
    t.name[bounded_name.index()] = '\0';
    t.name_len = bounded_name.to<decltype(t.name_len)>();
    t.fn = fn;
    t.interval_ms = interval_ms;
    t.one_shot = one_shot;
    t.shard = shard;
    timer_count = (slot + range_constant<1>()).to<NativeMetadataSize>();
    return true;
}

bool RouteConfig::refresh_timer_generation() {
    if (timer_count == 0) {
        timer_generation = 0;
        return true;
    }
    return allocate_timer_generation(timer_generation);
}

[[nodiscard]] bool RouteConfig::add_cache_instance(const char* name, i64 name_len, i64 capacity) {
    // These limits are the physical name storage and configured cache policy.
    range_int<0, sizeof(CacheInstanceEntry::name)> length;
    range_int<1, __int128_t{kMaxCacheCapacity} + 1> slots;
    range_int<0, kMaxCacheInstances> slot;
    if (!slot.try_set(cache_instance_count) || !length.try_set(name_len) ||
        !slots.try_set(capacity) || (!name && length.value() != 0))
        return false;
    range_int<0, kMaxCacheInstances> i;
    while (i < slot.value()) {
        const CacheInstanceEntry& e = i.at(cache_instances);
        if (range_int{e.name_len}.value() == length.value()) {
            bool same = true;
            range_int<0, sizeof(CacheInstanceEntry::name)> c;
            while (c < length.value()) {
                if (c.at(e.name) != name[c.index()]) {
                    same = false;
                    break;
                }
                if (!c.try_set_at_most(c + range_constant<1>(), length)) return false;
            }
            if (same) return false;
        }
        if (!i.try_set_at_most(i + range_constant<1>(), slot)) return false;
    }
    CacheInstanceEntry& e = slot.at(cache_instances);
    range_int<0, sizeof(CacheInstanceEntry::name)> c;
    while (c < length.value()) {
        c.at(e.name) = name[c.index()];
        if (!c.try_set_at_most(c + range_constant<1>(), length)) return false;
    }
    e.name[length.index()] = '\0';
    e.name_len = length.to<NativeMetadataSize>();
    e.capacity = slots.to<NativeMetadataSize>();
    cache_instance_count = (slot + range_constant<1>()).to<NativeMetadataSize>();
    return true;
}

[[nodiscard]] bool RouteConfig::add_hash_instance(
    const char* name, i64 name_len, u8 key_kind, i64 capacity, i64 max_key_bytes) {
    range_int<0, sizeof(HashInstanceEntry::name)> length;
    range_int<1, __int128_t{kMaxHashCapacity} + 1> slots;
    range_int<0, __int128_t{kMaxHashKeyBytes} + 1> key_bytes;
    range_int<0, kMaxHashInstances> slot;
    if (!slot.try_set(hash_instance_count) || !length.try_set(name_len) ||
        !slots.try_set(capacity) || !key_bytes.try_set(max_key_bytes) ||
        (!name && length.value() != 0) || key_kind > 2u ||
        (key_kind == 2u && key_bytes.value() == 0) || (key_kind != 2u && key_bytes.value() != 0))
        return false;
    range_int<0, kMaxHashInstances> i;
    while (i < slot.value()) {
        const HashInstanceEntry& e = i.at(hash_instances);
        if (range_int{e.name_len}.value() == length.value()) {
            bool same = true;
            range_int<0, sizeof(HashInstanceEntry::name)> c;
            while (c < length.value()) {
                if (c.at(e.name) != name[c.index()]) {
                    same = false;
                    break;
                }
                if (!c.try_set_at_most(c + range_constant<1>(), length)) return false;
            }
            if (same) return false;
        }
        if (!i.try_set_at_most(i + range_constant<1>(), slot)) return false;
    }
    HashInstanceEntry& e = slot.at(hash_instances);
    range_int<0, sizeof(HashInstanceEntry::name)> c;
    while (c < length.value()) {
        c.at(e.name) = name[c.index()];
        if (!c.try_set_at_most(c + range_constant<1>(), length)) return false;
    }
    e.name[length.index()] = '\0';
    e.name_len = length.to<NativeMetadataSize>();
    e.capacity = slots.to<NativeMetadataSize>();
    e.max_key_bytes = key_bytes.to<NativeMetadataSize>();
    e.key_kind = key_kind;
    hash_instance_count = (slot + range_constant<1>()).to<NativeMetadataSize>();
    return true;
}

[[nodiscard]] bool RouteConfig::add_gauge_instance(const char* name, i64 name_len, i64 capacity) {
    range_int<0, sizeof(GaugeInstanceEntry::name)> length;
    range_int<1, __int128_t{kMaxGaugeCapacity} + 1> slots;
    range_int<0, kMaxGaugeInstances> slot;
    if (!slot.try_set(gauge_instance_count) || !length.try_set(name_len) ||
        !slots.try_set(capacity) || (!name && length.value() != 0))
        return false;
    range_int<0, kMaxGaugeInstances> i;
    while (i < slot.value()) {
        const GaugeInstanceEntry& e = i.at(gauge_instances);
        if (range_int{e.name_len}.value() == length.value()) {
            bool same = true;
            range_int<0, sizeof(GaugeInstanceEntry::name)> c;
            while (c < length.value()) {
                if (c.at(e.name) != name[c.index()]) {
                    same = false;
                    break;
                }
                if (!c.try_set_at_most(c + range_constant<1>(), length)) return false;
            }
            if (same) return false;
        }
        if (!i.try_set_at_most(i + range_constant<1>(), slot)) return false;
    }
    GaugeInstanceEntry& e = slot.at(gauge_instances);
    range_int<0, sizeof(GaugeInstanceEntry::name)> c;
    while (c < length.value()) {
        c.at(e.name) = name[c.index()];
        if (!c.try_set_at_most(c + range_constant<1>(), length)) return false;
    }
    e.name[length.index()] = '\0';
    e.name_len = length.to<NativeMetadataSize>();
    e.capacity = slots.to<NativeMetadataSize>();
    gauge_instance_count = (slot + range_constant<1>()).to<NativeMetadataSize>();
    return true;
}

[[nodiscard]] bool RouteConfig::add_set_instance(const char* name,
                                                 i64 name_len,
                                                 u8 kind,
                                                 i64 capacity) {
    range_int<0, sizeof(SetInstanceEntry::name)> length;
    range_int<1, __int128_t{kMaxSetCapacity} + 1> slots;
    range_int<0, kMaxSetInstances> slot;
    if (!slot.try_set(set_instance_count) || !length.try_set(name_len) ||
        !slots.try_set(capacity) || (!name && length.value() != 0) || kind > 1u)
        return false;
    range_int<0, kMaxSetInstances> i;
    while (i < slot.value()) {
        const SetInstanceEntry& e = i.at(set_instances);
        if (range_int{e.name_len}.value() == length.value()) {
            bool same = true;
            range_int<0, sizeof(SetInstanceEntry::name)> c;
            while (c < length.value()) {
                if (c.at(e.name) != name[c.index()]) {
                    same = false;
                    break;
                }
                if (!c.try_set_at_most(c + range_constant<1>(), length)) return false;
            }
            if (same) return false;
        }
        if (!i.try_set_at_most(i + range_constant<1>(), slot)) return false;
    }
    SetInstanceEntry& e = slot.at(set_instances);
    range_int<0, sizeof(SetInstanceEntry::name)> c;
    while (c < length.value()) {
        c.at(e.name) = name[c.index()];
        if (!c.try_set_at_most(c + range_constant<1>(), length)) return false;
    }
    e.name[length.index()] = '\0';
    e.name_len = length.to<NativeMetadataSize>();
    e.capacity = slots.to<NativeMetadataSize>();
    e.kind = kind;
    set_instance_count = (slot + range_constant<1>()).to<NativeMetadataSize>();
    return true;
}

bool RouteConfig::validate_lru_instances() const {
    range_int<0, kMaxLruInstances + 1> count;
    if (!count.try_set(lru_instance_count)) return false;
    for (range_int<0, kMaxLruInstances + 1> i; i < count.value(); ++i) {
        const auto& e = lru_instances[i.index()];
        range_int<1, sizeof(LruInstanceEntry::name)> length;
        if (!length.try_set(e.name_len) || e.name[length.index()] != '\0' ||
            strnlen(e.name, length.to_u64()) != length.to_u64() ||
            !LruTable::validate_spec({e.capacity, e.ttl_us, e.max_key_bytes, e.max_value_bytes}))
            return false;
        for (range_int<0, kMaxLruInstances + 1> j; j < i.value(); ++j) {
            const auto& other = lru_instances[j.index()];
            if (other.name_len == e.name_len && memcmp(other.name, e.name, length.to_u64()) == 0)
                return false;
        }
    }
    return true;
}

bool RouteConfig::add_lru_instance(const char* name,
                                   i64 name_len,
                                   i64 capacity,
                                   i64 ttl_us,
                                   i64 max_key_bytes,
                                   i64 max_value_bytes) {
    range_int<0, kMaxLruInstances> slot;
    range_int<1, sizeof(LruInstanceEntry::name)> length;
    range_int<0, __int128_t{UINT32_MAX} + 1> slots, key_bytes, value_bytes;
    if (!slots.try_set(capacity) || !key_bytes.try_set(max_key_bytes) ||
        !value_bytes.try_set(max_value_bytes) || !validate_lru_instances() ||
        !slot.try_set(lru_instance_count) || !name || !length.try_set(name_len) ||
        strnlen(name, length.to_u64()) != length.to_u64() ||
        !LruTable::validate_spec({capacity, ttl_us, max_key_bytes, max_value_bytes}))
        return false;
    for (range_int<0, kMaxLruInstances> i; i < slot.value(); ++i) {
        const auto& e = i.at(lru_instances);
        if (e.name_len == length.to<NativeMetadataSize>() &&
            memcmp(e.name, name, length.to_u64()) == 0)
            return false;
    }
    auto& e = slot.at(lru_instances);
    memcpy(e.name, name, length.to_u64());
    e.name[length.index()] = '\0';
    e.name_len = length.to<NativeMetadataSize>();
    e.capacity = slots.to<NativeMetadataSize>();
    e.ttl_us = ttl_us;
    e.max_key_bytes = key_bytes.to<NativeMetadataSize>();
    e.max_value_bytes = value_bytes.to<NativeMetadataSize>();
    lru_instance_count = (slot + range_constant<1>()).to<NativeMetadataSize>();
    return true;
}

bool RouteConfig::is_routable_path(const char* path) {
    if (path == nullptr || path[0] != '/') return false;
    constexpr i64 kMaxPathLen = range_constant<RouteEntry::kMaxPathLen>().value();
    for (i64 i = 0; i < kMaxPathLen; i++) {
        const char ch = path[i];
        if (ch == '\0') return true;
        if (ch == '?' || ch == '#') return false;
    }
    return false;
}

bool RouteConfig::add_rs256_configuration(Str value) {
    range_int<0, __int128_t{Rs256Policies::kMaxPolicies} + 1> count;
    if (!count.try_set(rs256_configuration_count) ||
        rs256_configuration_bytes_used > sizeof(rs256_configuration_bytes))
        return false;
    range_int<0, Rs256Policies::kMaxPolicies> slot;
    range_int<0, __int128_t{Rs256Policies::kMaxPolicies} + 1> i;
    while (i < count.value()) {
        if (!slot.try_set(i.value())) return false;
        if (slot.at(rs256_configurations).eq(value)) return true;
        if (!i.try_set_at_most(i + range_constant<1>(), count)) return false;
    }
    range_int<0, sizeof(rs256_configuration_bytes) + 1> used;
    range_int<1, __int128_t{Rs256Policy::kMaxText} + 1> length;
    if (!value.ptr || !slot.try_set(count.value()) ||
        !used.try_set(rs256_configuration_bytes_used) || !length.try_set(value.len.value()))
        return false;
    const auto next_used = used + length;
    if (next_used.value() > range_constant<sizeof(rs256_configuration_bytes)>().value())
        return false;
    char* out = rs256_configuration_bytes + used.index();
    __builtin_memcpy(out, value.ptr, length.to_u64());
    slot.at(rs256_configurations) = {out, length.value()};
    rs256_configuration_count = (slot + range_constant<1>()).to<NativeMetadataSize>();
    rs256_configuration_bytes_used = next_used.to<NativeMetadataSize>();
    return true;
}

bool RouteConfig::add_es256_configuration(Str value) {
    range_int<0, __int128_t{Es256Policies::kMaxPolicies} + 1> count;
    if (!count.try_set(es256_configuration_count) ||
        es256_configuration_bytes_used > sizeof(es256_configuration_bytes))
        return false;
    range_int<0, Es256Policies::kMaxPolicies> slot;
    range_int<0, __int128_t{Es256Policies::kMaxPolicies} + 1> i;
    while (i < count.value()) {
        if (!slot.try_set(i.value())) return false;
        if (slot.at(es256_configurations).eq(value)) return true;
        if (!i.try_set_at_most(i + range_constant<1>(), count)) return false;
    }
    range_int<0, sizeof(es256_configuration_bytes) + 1> used;
    range_int<1, __int128_t{Es256Policy::kMaxText} + 1> length;
    if (!value.ptr || !slot.try_set(count.value()) ||
        !used.try_set(es256_configuration_bytes_used) || !length.try_set(value.len.value()))
        return false;
    const auto next_used = used + length;
    if (next_used.value() > range_constant<sizeof(es256_configuration_bytes)>().value())
        return false;
    char* out = es256_configuration_bytes + used.index();
    __builtin_memcpy(out, value.ptr, length.to_u64());
    slot.at(es256_configurations) = {out, length.value()};
    es256_configuration_count = (slot + range_constant<1>()).to<NativeMetadataSize>();
    es256_configuration_bytes_used = next_used.to<NativeMetadataSize>();
    return true;
}

u16 RouteConfig::add_validated_strict_local_response_policy(
    const StrictLocalResponsePolicySpec& policy) {
    using Bytes = range_int<0, __int128_t{kStrictLocalResponseBytesPoolBytes} + 1>;
    range_int<0, __int128_t{kMaxStrictLocalResponsePolicies} + 1> count;
    Bytes used;
    if (!count.try_set(strict_local_response_policy_count) ||
        !used.try_set(strict_local_response_bytes_used))
        return 0;
    range_int<0, kMaxStrictLocalResponsePolicies> slot;
    range_int<0, __int128_t{kMaxStrictLocalResponsePolicies} + 1> i;
    while (i < count.value()) {
        if (!slot.try_set(i.value())) return 0;
        const auto id = (slot + range_constant<1>()).to<u16>();
        if (!strict_local_response_policy_id_is_owned(id)) return 0;
        if (strict_local_response_policy_spec_equal(slot.at(strict_local_response_policies),
                                                    policy))
            return id;
        if (!i.try_set_at_most(i + range_constant<1>(), count)) return 0;
    }
    const Str fields[] = {policy.reason, policy.content_type, policy.server, policy.body};
    PolicyBytePlan<kStrictLocalResponseBytesPoolBytes, 4> bytes;
    if (!slot.try_set(count.value()) || !bytes.prepare(used, fields)) return 0;
    auto& dst = slot.at(strict_local_response_policies);
    dst.version = policy.version;
    dst.reserved0 = policy.reserved0;
    dst.status_code = policy.status_code;
    dst.date = policy.date;
    dst.connection = policy.connection;
    dst.head_mode = policy.head_mode;
    dst.header_order = policy.header_order;
    Str* const destinations[] = {&dst.reason, &dst.content_type, &dst.server, &dst.body};
    bytes.copy<true>(strict_local_response_bytes, fields, destinations);
    strict_local_response_bytes_used = bytes.end.template to<NativeMetadataSize>();
    const auto id = slot + range_constant<1>();
    strict_local_response_policy_count = id.to<NativeMetadataSize>();
    return id.to<u16>();
}

u16 RouteConfig::add_strict_local_response_policy(const StrictLocalResponsePolicySpec& policy) {
    if (!strict_local_response_policy_spec_valid(policy)) return 0;
    return add_validated_strict_local_response_policy(policy);
}

u16 RouteConfig::add_strict_local_response_policy_for_internal_propagation(
    const StrictLocalResponsePolicySpec& policy) {
    if (!strict_local_response_policy_spec_valid_for_internal_propagation(policy)) return 0;
    return add_validated_strict_local_response_policy(policy);
}

bool RouteConfig::set_unmatched_policy_id(u8 method_key, u16 policy_id) {
    const u32 slot = route_method_slot_from_key(method_key);
    range_int<1, __int128_t{kMaxStrictLocalResponsePolicies} + 1> policy_rank;
    if (slot == kRouteMethodSlotInvalid || !policy_rank.try_set(policy_id) ||
        !strict_local_response_policy_id_is_owned(policy_id) || unmatched_policy_ids[slot] != 0)
        return false;
    if ((slot == kRouteMethodAny || slot == kRouteMethodHead) &&
        (policy_rank - range_constant<1>()).at(strict_local_response_policies).head_mode !=
            StrictLocalResponseHeadMode::SuppressBody)
        return false;
    unmatched_policy_ids[slot] = policy_id;
    return true;
}

bool RouteConfig::set_pre_route_policy_id(u8 method_key, u16 policy_id) {
    const u32 slot = route_method_slot_from_key(method_key);
    range_int<1, __int128_t{kMaxStrictLocalResponsePolicies} + 1> policy_rank;
    if (slot == kRouteMethodSlotInvalid || slot == kRouteMethodAny ||
        !policy_rank.try_set(policy_id) || !strict_local_response_policy_id_is_owned(policy_id) ||
        pre_route_policy_ids[slot] != 0)
        return false;
    if (slot == kRouteMethodHead &&
        (policy_rank - range_constant<1>()).at(strict_local_response_policies).head_mode !=
            StrictLocalResponseHeadMode::SuppressBody)
        return false;
    pre_route_policy_ids[slot] = policy_id;
    return true;
}

bool RouteConfig::append_exact_strict_local_response_binding(
    const ExactStrictLocalResponseBinding& source, u16 owned_policy_id) {
    range_int<0, kMaxExactStrictLocalResponseBindings> entry;
    range_int<1, __int128_t{kMaxStrictLocalResponsePolicies} + 1> policy_rank;
    if (!entry.try_set(exact_strict_local_response_binding_count) ||
        !exact_strict_local_response_binding_shape_valid(source) ||
        !policy_rank.try_set(owned_policy_id) ||
        !strict_local_response_policy_id_is_owned(owned_policy_id))
        return false;
    const u32 slot = route_method_slot_from_key(source.method);
    if (slot == kRouteMethodSlotInvalid ||
        ((slot == kRouteMethodAny || slot == kRouteMethodHead) &&
         (policy_rank - range_constant<1>()).at(strict_local_response_policies).head_mode !=
             StrictLocalResponseHeadMode::SuppressBody))
        return false;
    range_int<0, kMaxExactStrictLocalResponseBindings> i;
    while (i < entry.value()) {
        const auto& prior = i.at(exact_strict_local_response_bindings);
        if (prior.method == source.method && prior.path_view == source.path_view &&
            prior.path_len == source.path_len &&
            __builtin_memcmp(prior.path, source.path, source.path_len) == 0)
            return false;
        if (!i.try_set_at_most(i + range_constant<1>(), entry)) return false;
    }
    auto& destination = entry.at(exact_strict_local_response_bindings);
    range_int<0, sizeof(destination.path)> byte;
    while (true) {
        byte.at(destination.path) = byte.at(source.path);
        if (!byte.try_set((byte + range_constant<1>()).value())) break;
    }
    destination.path_len = source.path_len;
    destination.method = source.method;
    destination.path_view = source.path_view;
    destination.policy_id = owned_policy_id;
    destination.reserved1 = source.reserved1;
    exact_strict_local_response_binding_count =
        (entry + range_constant<1>()).to<NativeMetadataSize>();
    return true;
}

bool RouteConfig::copy_validated_strict_local_response_table_from_owned(const RouteConfig& source) {
    if (has_strict_local_response_table_inventory()) return false;

    // Convert every source view to a checked integer offset before the
    // first destination write.  Public/forged views can carry an address
    // numerically inside the source pool without C++ array provenance, so
    // native pointer subtraction would itself be undefined even after the
    // address-range validation above.
    using Extent = range_int<0, __int128_t{kStrictLocalResponseBytesPoolBytes} + 1>;
    using Policies = checked_index_range<kMaxStrictLocalResponsePolicies>;
    Extent offsets[kMaxStrictLocalResponsePolicies][4]{};
    Extent used;
    Policies policies;
    if (!used.try_set(source.strict_local_response_bytes_used) ||
        !Policies::try_make(source.strict_local_response_policy_count, &policies))
        return false;
    auto checked_offset = [&] [[nodiscard]] (Str value, Extent* out) {
        decltype(strict_local_response_bytes_used) offset;
        return byte_span_offset_within(source.strict_local_response_bytes,
                                       used.value(),
                                       value.ptr,
                                       value.len.value(),
                                       &offset) &&
               out->try_set(offset);
    };
    for (auto i : policies) {
        const auto& src = i.at(source.strict_local_response_policies);
        auto& fields = i.at(offsets);
        if (!checked_offset(src.reason, &fields[0]) ||
            !checked_offset(src.content_type, &fields[1]) ||
            !checked_offset(src.server, &fields[2]) || !checked_offset(src.body, &fields[3]))
            return false;
    }

    if (used != 0)
        __builtin_memcpy(
            strict_local_response_bytes, source.strict_local_response_bytes, used.to_u64());
    auto anchor = [&](Extent offset, Str view) {
        range_int<0, kStrictLocalResponseBytesPoolBytes> slot;
        const char* const data = slot.try_set(offset.value())
                                     ? strict_local_response_bytes + slot.index()
                                     : strict_local_response_bytes + offset.index();
        return Str{data, view.len.value()};
    };
    for (auto i : policies) {
        const auto& src = i.at(source.strict_local_response_policies);
        auto& dst = i.at(strict_local_response_policies);
        const auto& fields = i.at(offsets);
        dst.version = src.version;
        dst.reserved0 = src.reserved0;
        dst.status_code = src.status_code;
        dst.date = src.date;
        dst.connection = src.connection;
        dst.head_mode = src.head_mode;
        dst.header_order = src.header_order;
        dst.reason = anchor(fields[0], src.reason);
        dst.content_type = anchor(fields[1], src.content_type);
        dst.server = anchor(fields[2], src.server);
        dst.body = anchor(fields[3], src.body);
    }
    strict_local_response_bytes_used = used.to<decltype(strict_local_response_bytes_used)>();
    strict_local_response_policy_count =
        policies.size().to<decltype(strict_local_response_policy_count)>();
    for (u32 i = 0; i < kStrictLocalResponseMethodSlots; i++) {
        pre_route_policy_ids[i] = source.pre_route_policy_ids[i];
        unmatched_policy_ids[i] = source.unmatched_policy_ids[i];
    }
    for (u32 i = 0; i < kMaxExactStrictLocalResponseBindings; i++) {
        const auto& src = source.exact_strict_local_response_bindings[i];
        auto& dst = exact_strict_local_response_bindings[i];
        constexpr i64 kPathBytes = sizeof(dst.path);
        for (i64 byte = 0; byte < kPathBytes; byte++) dst.path[byte] = src.path[byte];
        dst.path_len = src.path_len;
        dst.method = src.method;
        dst.path_view = src.path_view;
        dst.policy_id = src.policy_id;
        dst.reserved1 = src.reserved1;
    }
    exact_strict_local_response_binding_count = source.exact_strict_local_response_binding_count;
    return true;
}

bool RouteConfig::copy_strict_local_response_table_from_owned(const RouteConfig& source) {
    if (!source.strict_local_response_table_is_valid()) return false;
    for (u32 i = 0; i < source.strict_local_response_policy_count; i++)
        if (!strict_local_response_policy_spec_valid(source.strict_local_response_policies[i]))
            return false;
    return copy_validated_strict_local_response_table_from_owned(source);
}

bool RouteConfig::copy_strict_local_response_table_from_owned_for_internal_propagation(
    const RouteConfig& source) {
    if (!source.strict_local_response_table_is_valid()) return false;
    return copy_validated_strict_local_response_table_from_owned(source);
}

bool RouteConfig::copy_unmatched_policy_table_from_owned(const RouteConfig& source) {
    if (source.has_pre_route_metadata() || source.has_exact_strict_local_response_inventory())
        return false;
    return copy_strict_local_response_table_from_owned(source);
}

bool RouteConfig::copy_unmatched_policy_table_from_owned_for_internal_propagation(
    const RouteConfig& source) {
    if (source.has_pre_route_metadata() || source.has_exact_strict_local_response_inventory())
        return false;
    return copy_strict_local_response_table_from_owned_for_internal_propagation(source);
}

bool RouteConfig::populate_dispatch_state(const RouteEntry& r) {
    const Str path_view{r.path, range_int{r.path_len}.value()};
    range_int<0, kMaxRoutes> route;
    if (!route.try_set(route_count)) return false;
    const auto idx = route.to<u16>();
    if (r.host_len != 0) {
        if (r.host_len > 253 || r.host[r.host_len] != '\0' ||
            !route_host_pattern_valid({r.host, r.host_len}))
            return false;
        range_int<0, __int128_t{kMaxHostScopes} + 1> count;
        if (!count.try_set(host_scope_count)) return false;
        range_int<0, __int128_t{kMaxHostScopes} + 1> scope;
        range_int<0, kMaxHostScopes> slot;
        while (scope < count.value()) {
            if (!slot.try_set(scope.value())) return false;
            const auto& prior = slot.at(host_scopes);
            if (route_host_equal({prior.name, prior.length}, {r.host, r.host_len})) break;
            if (!scope.try_set_at_most(scope + range_constant<1>(), count)) return false;
        }
        if (scope == count.value()) {
            if (!slot.try_set(scope.value())) return false;
            auto& created = slot.at(host_scopes);
            if (dispatch_kind_ == DispatchKind::ArtJit ? !created.art.init(1)
                                                       : !created.segments.init(1))
                return false;
            __builtin_memcpy(created.name, r.host, r.host_len);
            created.length = r.host_len;
            host_scope_count = (slot + range_constant<1>()).to<decltype(host_scope_count)>();
        }
        auto& state = slot.at(host_scopes);
        return dispatch_kind_ == DispatchKind::ArtJit
                   ? state.art[0].insert(path_view, r.method, idx)
                   : state.segments[0].insert(path_view, r.method, idx);
    }
    switch (dispatch_kind_) {
        case DispatchKind::ArtJit:
            return art_state.insert(path_view, r.method, idx);
        case DispatchKind::SegmentTrie:
            return trie.insert(path_view, r.method, idx);
    }
    __builtin_unreachable();
}

bool RouteConfig::add_proxy(const char* path, u8 method, u16 upstream_id) {
    range_int<0, kMaxRoutes> index;
    if (!index.try_set(route_count)) return false;
    if (upstream_id >= upstream_count) return false;
    if (!is_routable_path(path)) return false;
    if (!dispatch_accepts_path_shape(path)) return false;
    if (!param_count_fits(path)) return false;
    const u8 method_key = route_method_key_from_legacy_char(method);
    if (route_method_slot(method_key) == kMethodSlotInvalid) return false;
    auto& r = index.at(routes);
    if (!copy_route_path(path, r)) return false;
    r.method = method_key;
    r.action = RouteAction::Proxy;
    r.upstream_id = upstream_id;
    r.status_code = 0;
    r.fn = nullptr;
    r.needs_req_body = false;
    r.forward_preflight_mode = ForwardPreflightMode::None;
    r.preflight_forward_policy_bundle_id = 0;
    if (!populate_dispatch_state(r)) {
        return false;  // active dispatch at capacity — fail loud
    }
    route_count = (index + range_constant<1>()).to<NativeMetadataSize>();
    return true;
}

[[nodiscard]] bool RouteConfig::add_ws_terminate(
    [[maybe_unused]] const char* path,
    [[maybe_unused]] u8 method,
    [[maybe_unused]] u16 upstream_id,
    [[maybe_unused]] WsMessageHandlerFn handler,
    [[maybe_unused]] i64 max_message_size,
    [[maybe_unused]] u16 close_code,
    [[maybe_unused]] WsTextRewrite forward_text,
    [[maybe_unused]] Str close_reason,
    [[maybe_unused]] const WsClosePolicy* close_policies,
    [[maybe_unused]] i64 close_policy_count,
    [[maybe_unused]] const WsTextRewrite* forward_texts,
    [[maybe_unused]] i64 forward_text_count,
    [[maybe_unused]] Str subprotocol) {
#if !RUT_ENABLE_WEBSOCKET
    // The 101/tunnel path is compiled out in this build — a terminate route could
    // never enter terminate mode, so fail loud instead of publishing an unusable route.
    return false;
#else
    WsClosePolicyCount close_count;
    WsForwardTextCount forward_count;
    if (!close_count.try_set(close_policy_count) || !forward_count.try_set(forward_text_count) ||
        !ws_terminate_metadata_valid(handler,
                                     max_message_size,
                                     close_code,
                                     forward_text,
                                     close_reason,
                                     close_policies,
                                     close_count,
                                     forward_texts,
                                     forward_count,
                                     subprotocol))
        return false;
    range_int<1, kWsMaxMessageCapacity + 1> size;
    if (!size.try_set(max_message_size)) return false;
    range_int<0, kMaxRoutes> slot;
    if (!slot.try_set(route_count) || !add_proxy(path, method, upstream_id)) return false;
    auto& r = slot.at(routes);
    set_ws_terminate_metadata(r,
                              handler,
                              size.to<u32>(),
                              close_code,
                              forward_text,
                              close_reason,
                              close_policies,
                              close_count,
                              forward_texts,
                              forward_count,
                              subprotocol);
    return true;
#endif
}

[[nodiscard]] bool RouteConfig::attach_ws_terminate_to_jit(
    [[maybe_unused]] u32 route_index,
    [[maybe_unused]] const char* path,
    [[maybe_unused]] u8 method,
    [[maybe_unused]] u16 upstream_id,
    [[maybe_unused]] WsMessageHandlerFn handler,
    [[maybe_unused]] i64 max_message_size,
    [[maybe_unused]] u16 close_code,
    [[maybe_unused]] WsTextRewrite forward_text,
    [[maybe_unused]] Str close_reason,
    [[maybe_unused]] const WsClosePolicy* close_policies,
    [[maybe_unused]] i64 close_policy_count,
    [[maybe_unused]] const WsTextRewrite* forward_texts,
    [[maybe_unused]] i64 forward_text_count,
    [[maybe_unused]] Str subprotocol) {
#if !RUT_ENABLE_WEBSOCKET
    return false;
#else
    WsClosePolicyCount close_count;
    WsForwardTextCount forward_count;
    if (route_index >= route_count || path == nullptr || upstream_id >= upstream_count ||
        !close_count.try_set(close_policy_count) || !forward_count.try_set(forward_text_count) ||
        !ws_terminate_metadata_valid(handler,
                                     max_message_size,
                                     close_code,
                                     forward_text,
                                     close_reason,
                                     close_policies,
                                     close_count,
                                     forward_texts,
                                     forward_count,
                                     subprotocol))
        return false;
    RouteEntry& route = routes[route_index];
    const u8 method_key = route_method_key_from_legacy_char(method);
    if (route.action != RouteAction::JitHandler || route.fn == nullptr ||
        route.method != method_key || route.ws_terminate || route.ws_frame_handler != nullptr)
        return false;
    constexpr i64 kMaxPathLen = range_constant<RouteEntry::kMaxPathLen>().value();
    i64 path_len = 0;
    while (path_len < kMaxPathLen && path[path_len]) path_len++;
    if (path_len >= kMaxPathLen || path_len != range_int{route.path_len}.value() ||
        path[path_len] != '\0')
        return false;
    for (i64 i = 0; i < path_len; i++)
        if (route.path[i] != path[i]) return false;
    range_int<1, kWsMaxMessageCapacity + 1> size;
    if (!size.try_set(max_message_size)) return false;
    route.upstream_id = upstream_id;
    set_ws_terminate_metadata(route,
                              handler,
                              size.to<u32>(),
                              close_code,
                              forward_text,
                              close_reason,
                              close_policies,
                              close_count,
                              forward_texts,
                              forward_count,
                              subprotocol);
    return true;
#endif
}

[[nodiscard]] bool RouteConfig::set_route_rate_limit(u32 idx, i64 max, i64 window_sec, i64 burst) {
    if (idx >= route_count) return false;
    if (max < 0 || window_sec < 0 || burst < 0) return false;
    RateLimitRuleSet replacement{};
    if (max > 0 && window_sec > 0 && replacement.add_rule(max, window_sec, burst) < 0) return false;

    RouteEntry& route = routes[idx];
    const RateLimitRuleSet previous_rules = route.rate_limit;
    u64 previous_ids[kMaxRateLimitRules];
    for (u32 i = 0; i < kMaxRateLimitRules; i++) previous_ids[i] = route.rate_limit_ids[i];
    route.rate_limit = replacement;
    if (refresh_route_rate_limit_ids(idx)) return true;

    route.rate_limit = previous_rules;
    for (u32 i = 0; i < kMaxRateLimitRules; i++) route.rate_limit_ids[i] = previous_ids[i];
    return false;
}

[[nodiscard]] bool RouteConfig::add_route_rate_limit_rule(
    u32 idx, i64 max, i64 window_sec, RateLimitScope scope, i64 burst) {
    if (idx >= route_count) return false;
    RouteEntry& route = routes[idx];
    const RateLimitRuleSet previous_rules = route.rate_limit;
    u64 previous_ids[kMaxRateLimitRules];
    for (u32 i = 0; i < kMaxRateLimitRules; i++) previous_ids[i] = route.rate_limit_ids[i];
    if (route.rate_limit.add_rule(max, window_sec, burst, scope) < 0) return false;
    if (refresh_route_rate_limit_ids(idx)) return true;
    route.rate_limit = previous_rules;
    for (u32 i = 0; i < kMaxRateLimitRules; i++) route.rate_limit_ids[i] = previous_ids[i];
    return false;
}

[[nodiscard]] bool RouteConfig::add_route_rate_limit_key(u32 idx,
                                                         RateLimitKeyKind kind,
                                                         const char* name,
                                                         i64 name_len) {
    if (idx >= route_count) return false;
    RateLimitRuleSet& rs = routes[idx].rate_limit;
    range_int<1, __int128_t{kMaxRateLimitRules} + 1> rule_count;
    if (!rule_count.try_set(rs.count)) return false;
    const RateLimitRuleSet previous_rules = rs;
    u64 previous_ids[kMaxRateLimitRules];
    for (u32 i = 0; i < kMaxRateLimitRules; i++) previous_ids[i] = routes[idx].rate_limit_ids[i];
    auto& last_rule = (rule_count - range_constant<1>()).at(rs.rules);
    if (!last_rule.key.add(kind, name, name_len)) return false;
    if (refresh_route_rate_limit_ids(idx)) return true;
    rs = previous_rules;
    for (u32 i = 0; i < kMaxRateLimitRules; i++) routes[idx].rate_limit_ids[i] = previous_ids[i];
    return false;
}

bool RouteConfig::refresh_route_rate_limit_ids(u32 idx) {
    range_int<0, __int128_t{kMaxRoutes} + 1> count;
    range_int<0, kMaxRoutes> index;
    if (!count.try_set(route_count) || !index.try_set(idx) || index >= count.value()) return false;
    RouteEntry& route = index.at(routes);
    if (!rate_limit_route_shape_valid(route)) return false;
    range_int<0, __int128_t{kMaxRateLimitRules} + 1> length;
    if (!length.try_set(route.rate_limit.count)) return false;
    for (auto& id : route.rate_limit_ids) id = 0;
    const u64 route_id = rate_limit_route_id(route);
    range_int<0, __int128_t{kMaxRateLimitRules} + 1> i;
    while (i < length.value()) {
        range_int<0, kMaxRateLimitRules> rule;
        if (!rule.try_set(i.value())) return false;
        range_int<0, __int128_t{kMaxRateLimitRules} + 1> rank, previous;
        while (previous < i.value()) {
            range_int<0, kMaxRateLimitRules> prior;
            if (!prior.try_set(previous.value())) return false;
            if (rate_limit_rule_identity_equal(prior.at(route.rate_limit.rules),
                                               rule.at(route.rate_limit.rules)) &&
                !rank.try_set_at_most(rank + range_constant<1>(), i))
                return false;
            if (!previous.try_set_at_most(previous + range_constant<1>(), i)) return false;
        }
        rule.at(route.rate_limit_ids) = rate_limit_rule_id(
            route_id, rule.at(route.rate_limit.rules), rank.to<RateLimitHashWord>());
        if (!i.try_set_at_most(i + range_constant<1>(), length)) return false;
    }
    return true;
}

bool RouteConfig::refresh_all_rate_limit_ids() {
    for (u32 i = 0; i < route_count; i++)
        if (!refresh_route_rate_limit_ids(i)) return false;
    return true;
}

bool RouteConfig::set_route_http_cache(u32 idx, u32 ttl) {
    range_int<0, __int128_t{kMaxRoutes} + 1> length, count;
    range_int<0, kMaxRoutes> index;
    range_int<0, HttpCache::kMaxTtl + 1> requested_ttl;
    if (!length.try_set(route_count) || !index.try_set(idx) || index >= length.value() ||
        !requested_ttl.try_set(ttl) || (ttl != 0 && index.at(routes).method != kRouteMethodGet) ||
        !count.try_set(http_cache_route_count) || count > length.value())
        return false;
    auto& route = index.at(routes);
    if (route.http_cache_ttl != 0) {
        range_int<1, __int128_t{kMaxRoutes} + 1> positive;
        if (!positive.try_set(count.value())) return false;
        if (ttl == 0) count = positive - range_constant<1>();
    } else if (ttl != 0 && !count.try_set_at_most(count + range_constant<1>(), length)) {
        return false;
    }
    route.http_cache_ttl = requested_ttl.to<decltype(route.http_cache_ttl)>();
    http_cache_route_count = count.to<decltype(http_cache_route_count)>();
    return true;
}

bool RouteConfig::set_route_throttle(u32 idx, u32 down_bps) {
    if (idx >= route_count) return false;
    routes[idx].throttle_down_bps = down_bps;
    return true;
}

[[nodiscard]] bool RouteConfig::set_route_compress(i64 idx, RouteCompressConfig compress) {
    if (idx < 0 || idx >= range_int{route_count}.value() || !compress.valid()) return false;
    routes[idx].compress = compress;
    return true;
}

bool RouteConfig::set_upstream_max_inflight(u32 uid, u32 max_inflight) {
    if (uid >= upstream_count) return false;
    upstreams[uid].max_inflight = max_inflight;
    return true;
}

bool RouteConfig::set_upstream_health_check(u32 uid,
                                            const char* path,
                                            u32 path_len,
                                            u32 interval_ms,
                                            u16 status,
                                            ActiveHealthThresholds thresholds,
                                            ActiveHealthType type,
                                            u32 timeout_ms,
                                            Str host,
                                            ActiveHealthStatuses statuses,
                                            bool require_initial_success,
                                            u32 unhealthy_interval_ms,
                                            u8 concurrency,
                                            ActiveHealthStatuses unhealthy,
                                            ActiveHealthHeaders headers,
                                            Str https_sni) {
    if (uid >= upstream_count) return false;
    UpstreamTarget& up = upstreams[uid];
    range_int<0, sizeof(up.hc_path)> path_end;
    if ((interval_ms == 0 && (!up.passive_health.valid() || up.http2)) ||
        concurrency > UpstreamTarget::kMaxBackends || !headers.valid() ||
        (headers.count && type == ActiveHealthType::Tcp) ||
        (host.len.value() && (!active_health_host_valid(host) || type == ActiveHealthType::Tcp)) ||
        (https_sni.len.value() && (!valid_probe_tls_name(https_sni) || !up.tls.enabled ||
                                   up.http2 || type != ActiveHealthType::Http)) ||
        !path_end.try_set(path_len) ||
        !valid_active_health_check(type,
                                   path,
                                   path_len,
                                   interval_ms,
                                   status,
                                   thresholds,
                                   timeout_ms,
                                   statuses,
                                   unhealthy_interval_ms,
                                   up.passive_health.enabled,
                                   require_initial_success,
                                   unhealthy) ||
        (up.http2 && type != ActiveHealthType::Tcp))
        return false;
    range_int<0, sizeof(up.hc_https_sni)> sni_end;
    range_int<0, sizeof(up.hc_host)> host_end;
    if (!sni_end.try_set(https_sni.len.value()) || !host_end.try_set(host.len.value()))
        return false;
    const auto copy_field = []<size_t Capacity>(char (&destination)[Capacity],
                                                const char* source,
                                                range_int<0, __int128_t{Capacity}> end) {
        checked_index_range<Capacity - 1> slots;
        if (!decltype(slots)::try_make(end.value(), &slots))
            RUT_TRAP("Health check copy length invariant violated");
        for (const auto slot : slots) slot.at(destination) = source[slot.index()];
        end.at(destination) = '\0';
    };
    up.hc_headers = headers;
    copy_field(up.hc_https_sni, https_sni.ptr, sni_end);
    up.hc_https_sni_len = sni_end.to<decltype(up.hc_https_sni_len)>();
    copy_field(up.hc_host, host.ptr, host_end);
    up.hc_host_len = host_end.to<decltype(up.hc_host_len)>();
    copy_field(up.hc_path, path, path_end);
    up.hc_path_len = path_len;
    up.hc_interval_ms = interval_ms;
    up.hc_unhealthy_interval_ms = unhealthy_interval_ms;
    up.hc_concurrency = concurrency;
    up.hc_expected_status = status;
    up.hc_healthy_statuses = statuses;
    up.hc_unhealthy_statuses = unhealthy;
    up.hc_thresholds = thresholds;
    up.hc_type = type;
    up.hc_timeout_ms = timeout_ms;
    up.hc_require_initial_success = require_initial_success;
    up.hc_enabled = true;
    return true;
}

bool RouteConfig::add_static(const char* path, u8 method, u16 status) {
    range_int<0, kMaxRoutes> index;
    if (!index.try_set(route_count)) return false;
    if (!is_routable_path(path)) return false;
    if (!dispatch_accepts_path_shape(path)) return false;
    if (!param_count_fits(path)) return false;
    const u8 method_key = route_method_key_from_legacy_char(method);
    if (route_method_slot(method_key) == kMethodSlotInvalid) return false;
    auto& r = index.at(routes);
    if (!copy_route_path(path, r)) return false;
    r.method = method_key;
    r.action = RouteAction::Static;
    r.upstream_id = 0;
    r.status_code = status;
    r.fn = nullptr;
    r.needs_req_body = false;
    r.forward_preflight_mode = ForwardPreflightMode::None;
    r.preflight_forward_policy_bundle_id = 0;
    if (!populate_dispatch_state(r)) {
        return false;
    }
    route_count = (index + range_constant<1>()).to<NativeMetadataSize>();
    return true;
}

[[nodiscard]] bool RouteConfig::ws_terminate_metadata_valid(WsMessageHandlerFn handler,
                                                            i64 max_message_size,
                                                            u16 close_code,
                                                            WsTextRewrite forward_text,
                                                            Str close_reason,
                                                            const WsClosePolicy* close_policies,
                                                            WsClosePolicyCount close_policy_count,
                                                            const WsTextRewrite* forward_texts,
                                                            WsForwardTextCount forward_text_count,
                                                            Str subprotocol) {
    if (subprotocol.len.value() > range_constant<SlicePool::kSliceSize>().value() ||
        (subprotocol.len.value() != 0 && !ws_valid_subprotocol(subprotocol)))
        return false;
    range_int<1, kWsMaxMessageCapacity + 1> size;
    if (handler == nullptr || !size.try_set(max_message_size) ||
        !ws_valid_text_rewrite(forward_text, size.to_u64()) || !ws_valid_close_code(close_code) ||
        !ws_valid_close_reason(close_reason) ||
        (close_policy_count != 0 && close_policies == nullptr) ||
        (forward_text_count != 0 && forward_texts == nullptr))
        return false;
    for (i64 i = 0; i < close_policy_count.value(); i++)
        if (!ws_valid_close_code(close_policies[i].code) ||
            !ws_valid_close_reason(close_policies[i].reason))
            return false;
    for (i64 i = 0; i < forward_text_count.value(); i++)
        if (!ws_valid_text_rewrite(forward_texts[i], size.to_u64())) return false;
    return true;
}

void RouteConfig::set_ws_terminate_metadata(RouteEntry& route,
                                            WsMessageHandlerFn handler,
                                            u32 max_message_size,
                                            u16 close_code,
                                            WsTextRewrite forward_text,
                                            Str close_reason,
                                            const WsClosePolicy* close_policies,
                                            WsClosePolicyCount close_policy_count,
                                            const WsTextRewrite* forward_texts,
                                            WsForwardTextCount forward_text_count,
                                            Str subprotocol) {
    route.ws_terminate = true;
    route.ws_frame_handler = handler;
    route.ws_max_message_size = max_message_size;
    route.ws_subprotocol = subprotocol;
    route.ws_close_code = close_code;
    route.ws_close_reason = close_reason;
    route.ws_close_policy_count = close_policy_count.to<RouteEntry::NativeWsPolicyCount>();
    for (i64 i = 0; i < close_policy_count.value(); i++)
        route.ws_close_policies[i] = close_policies[i];
    route.ws_forward_text = forward_text;
    route.ws_forward_text_count = forward_text_count.to<RouteEntry::NativeWsPolicyCount>();
    for (i64 i = 0; i < forward_text_count.value(); i++)
        route.ws_forward_texts[i] = forward_texts[i];
}

bool RouteConfig::add_verified_jit_handler(const char* path,
                                           u8 method,
                                           jit::HandlerFn fn,
                                           bool needs_req_body,
                                           ForwardPreflightMode forward_preflight_mode,
                                           u16 preflight_forward_policy_bundle_id,
                                           Str host) {
    range_int<0, kMaxRoutes> index;
    if (!index.try_set(route_count)) return false;
    if (fn == nullptr) return false;
    if (!forward_preflight_mode_valid(forward_preflight_mode) ||
        !forward_preflight_metadata_is_verified_runtime_safe(forward_preflight_mode,
                                                             preflight_forward_policy_bundle_id))
        return false;
    if (forward_preflight_mode_can_own_runtime_deadline(forward_preflight_mode) &&
        (!policy_bundle_id_is_valid(preflight_forward_policy_bundle_id) ||
         !response_read_timeout_seconds_valid(
             policy_bundles[range_int{preflight_forward_policy_bundle_id}.template to<i64>() - 1]
                 .response_read_timeout_seconds)))
        return false;
    if (!is_routable_path(path)) return false;
    if (!dispatch_accepts_path_shape(path)) return false;
    if (!param_count_fits(path)) return false;
    const u8 method_key = route_method_key_from_legacy_char(method);
    if (route_method_slot(method_key) == kMethodSlotInvalid) return false;
    if (forward_preflight_mode == ForwardPreflightMode::AfterCanonicalSelection &&
        (needs_req_body || method_key == kRouteMethodAny ||
         !complete_content_length_route_method_is_admitted(method_key) ||
         !forward_response_buffering_uses_content_length_machinery(
             policy_bundles[range_int{preflight_forward_policy_bundle_id}.template to<i64>() - 1]
                 .response_buffering)))
        return false;
    if (forward_preflight_mode == ForwardPreflightMode::AfterRequestFramingSelection &&
        (needs_req_body ||
         ((method_key != kRouteMethodHead && method_key != kRouteMethodGet) ||
          (method_key == kRouteMethodHead &&
           policy_bundles[range_int{preflight_forward_policy_bundle_id}.template to<i64>() - 1]
                   .response_buffering != ForwardResponseBufferingMode::None) ||
          (method_key == kRouteMethodGet &&
           !forward_response_buffering_uses_content_length_machinery(
               policy_bundles[range_int{preflight_forward_policy_bundle_id}.template to<i64>() - 1]
                   .response_buffering)))))
        return false;
    auto& r = index.at(routes);
    if (!copy_route_path(path, r)) return false;
    r.method = method_key;
    r.action = RouteAction::JitHandler;
    r.upstream_id = 0;
    r.status_code = 0;
    r.fn = fn;
    if (host.len.value() != 0 && !route_host_pattern_valid(host)) return false;
    range_int<0, sizeof(r.host)> host_end;
    if (!host_end.try_set(host.len.value())) return false;
    r.host_len = host_end.to<decltype(r.host_len)>();
    if (host_end != 0 && host.ptr[0] == '[') {
        if (!route_host_from_authority(host, r.host, &r.host_len)) return false;
    } else {
        checked_index_range<sizeof(r.host) - 1> host_slots;
        if (!decltype(host_slots)::try_make(host_end.value(), &host_slots))
            RUT_TRAP("Route host length invariant violated");
        for (const auto slot : host_slots)
            slot.at(r.host) = route_host_lower(host.ptr[slot.index()]);
        host_end.at(r.host) = '\0';
    }
    r.needs_req_body = needs_req_body;
    r.needs_password_gateway = 0;
    r.forward_preflight_mode = forward_preflight_mode;
    r.preflight_forward_policy_bundle_id = preflight_forward_policy_bundle_id;
    if (!populate_dispatch_state(r)) {
        return false;
    }
    route_count = (index + range_constant<1>()).to<NativeMetadataSize>();
    return true;
}

bool RouteConfig::add_jit_handler(const char* path,
                                  u8 method,
                                  jit::HandlerFn fn,
                                  bool needs_req_body,
                                  ForwardPreflightMode forward_preflight_mode,
                                  u16 preflight_forward_policy_bundle_id,
                                  Str host) {
    if (!forward_preflight_metadata_is_eager_runtime_safe(forward_preflight_mode,
                                                          preflight_forward_policy_bundle_id))
        return false;
    return add_verified_jit_handler(path,
                                    method,
                                    fn,
                                    needs_req_body,
                                    forward_preflight_mode,
                                    preflight_forward_policy_bundle_id,
                                    host);
}

bool RouteConfig::add_jit_handler(const char* path,
                                  u8 method,
                                  jit::HandlerFn fn,
                                  bool needs_req_body,
                                  u16 preflight_forward_policy_bundle_id) {
    const ForwardPreflightMode mode = preflight_forward_policy_bundle_id == 0
                                          ? ForwardPreflightMode::None
                                          : ForwardPreflightMode::EagerDirect;
    return add_jit_handler(
        path, method, fn, needs_req_body, mode, preflight_forward_policy_bundle_id);
}

[[nodiscard]] u16 RouteConfig::add_response_body(const char* data, i64 len) {
    using PoolBytes = range_int<0, __int128_t{kResponseBodyPoolBytes} + 1>;
    PoolBytes used, length, end;
    range_int<0, kMaxResponseBodies> idx;
    if (!idx.try_set(response_body_count) || !used.try_set(body_pool_used) ||
        !length.try_set(len) || (len != 0 && data == nullptr) ||
        !end.try_set((used + length).value()))
        return 0;
    range_int<0, kResponseBodyPoolBytes> start;
    char* dst = start.try_set(used.value()) ? body_pool + start.index() : body_pool + used.index();
    copy_policy_bytes(dst, data, length);
    body_pool_used = end.to<NativeMetadataSize>();
    idx.at(response_bodies) = {dst, length.to<NativeMetadataSize>()};
    const auto id = idx + range_constant<1>();
    response_body_count = id.to<NativeMetadataSize>();
    return id.to<u16>();  // 1-based; 0 reserved
}

[[nodiscard]] u16 RouteConfig::add_response_body_view(const char* data, i64 len) {
    range_int<0, (1ull << 20u) + 1u> length;
    range_int<0, kMaxResponseBodies> idx;
    if (!idx.try_set(response_body_count) || !length.try_set(len) || (len != 0 && data == nullptr))
        return 0;
    idx.at(response_bodies) = {data, length.to<NativeMetadataSize>()};
    const auto id = idx + range_constant<1>();
    response_body_count = id.to<NativeMetadataSize>();
    return id.to<u16>();
}

u16 RouteConfig::add_response_header_set(const char* const* keys,
                                         const u32* key_lens,
                                         const char* const* values,
                                         const u32* value_lens,
                                         u32 count) {
    if (keys == nullptr || values == nullptr || key_lens == nullptr || value_lens == nullptr)
        return 0;
    range_int<0, kMaxResponseHeaderSets> set_index;
    range_int<1, __int128_t{kMaxHeadersPerSet} + 1> pair_count;
    using EntryOffset = range_int<0, __int128_t{kMaxHeaderPoolEntries} + 1>;
    using ByteOffset = range_int<0, __int128_t{kResponseHeaderBytesPoolBytes} + 1>;
    EntryOffset first_entry, end_entry;
    ByteOffset bytes_used;
    if (!set_index.try_set(response_header_set_count) || !pair_count.try_set(count) ||
        !first_entry.try_set(header_pool_used) ||
        !end_entry.try_set((first_entry + pair_count).value()) ||
        !bytes_used.try_set(header_bytes_pool_used))
        return 0;
    // Validate all headers and their destination offsets before copying bytes.
    struct HeaderOffsets {
        ByteOffset key, value;
    };
    HeaderOffsets offsets[kMaxHeadersPerSet];
    const auto last = pair_count - range_constant<1>();
    range_int<0, kMaxHeadersPerSet> field;
    do {
        const auto key_len = range_int{key_lens[field.index()]};
        const auto value_len = range_int{value_lens[field.index()]};
        auto& dst = field.at(offsets);
        dst.key = bytes_used;
        if (!dst.value.try_set((dst.key + key_len).value()) ||
            !bytes_used.try_set((dst.value + value_len).value()) ||
            (key_len > 0 && keys[field.index()] == nullptr) ||
            (value_len > 0 && values[field.index()] == nullptr) ||
            validate_response_header(
                keys[field.index()], key_len, values[field.index()], value_len) !=
                HttpHeaderValidation::Ok)
            return 0;
    } while (field.try_set_at_most(field + range_constant<1>(), last));
    const auto entry_start =
        first_entry.min(range_constant<__int128_t{kMaxHeaderPoolEntries} - 1>());
    auto* key_entry = header_keys + entry_start.index();
    auto* value_entry = header_values + entry_start.index();
    field = range_constant<0>();
    do {
        constexpr auto last_byte = range_constant<sizeof(header_bytes_pool) - 1>();
        const auto& offset = field.at(offsets);
        const auto key_slot = offset.key.min(last_byte);
        range_int<0, sizeof(header_bytes_pool)> value_slot;
        const auto key_len = range_int{key_lens[field.index()]};
        const auto value_len = range_int{value_lens[field.index()]};
        char* key_dst = header_bytes_pool + key_slot.index();
        char* value_dst = value_slot.try_set(offset.value.value())
                              ? header_bytes_pool + value_slot.index()
                              : header_bytes_pool + offset.value.index();
        copy_policy_bytes(key_dst, keys[field.index()], key_len);
        copy_policy_bytes(value_dst, values[field.index()], value_len);
        key_entry[field.index()] = {key_dst, key_lens[field.index()]};
        value_entry[field.index()] = {value_dst, value_lens[field.index()]};
    } while (field.try_set_at_most(field + range_constant<1>(), last));
    header_pool_used = end_entry.to<NativeMetadataSize>();
    header_bytes_pool_used = bytes_used.to<NativeMetadataSize>();
    set_index.at(response_header_sets) = {first_entry.to<u16>(), pair_count.to<u16>()};
    const auto set_id = set_index + range_constant<1>();
    response_header_set_count = set_id.to<NativeMetadataSize>();
    return set_id.to<u16>();  // 1-based; 0 reserved
}

u16 RouteConfig::add_response_policy(const ForwardResponsePolicySpec& policy) {
    if (!response_policy_spec_valid(policy)) return 0;
    range_int<0, __int128_t{kMaxResponsePolicies} + 1> count;
    if (!count.try_set(response_policy_count)) return 0;
    range_int<0, kMaxResponsePolicies> slot;
    range_int<0, __int128_t{kMaxResponsePolicies} + 1> i;
    while (i < count.value()) {
        if (!slot.try_set(i.value())) return 0;
        if (response_policy_spec_equal(slot.at(response_policies), policy))
            return (slot + range_constant<1>()).to<u16>();
        if (!i.try_set_at_most(i + range_constant<1>(), count)) return 0;
    }
    constexpr i64 kMaxHideFieldCount = __int128_t{kMaxResponsePolicyHideHeaders} + 1;
    using Plan = PolicyBytePlan<kResponsePolicyBytesPoolBytes, kMaxHideFieldCount>;
    Plan bytes;
    Plan::Offset used;
    range_int<0, kMaxHideFieldCount> hidden;
    if (!slot.try_set(count.value()) || !used.try_set(response_policy_bytes_used) ||
        !hidden.try_set(policy.hide_header_count))
        return 0;
    Str fields[kMaxHideFieldCount]{};
    fields[0] = policy.server;
    range_int<0, kMaxHideFieldCount> h;
    while (h < hidden.value()) {
        range_int<0, kMaxResponsePolicyHideHeaders> index;
        if (!index.try_set(h.value())) return 0;
        (index + range_constant<1>()).at(fields) = index.at(policy.hide_headers);
        if (!h.try_set_at_most(h + range_constant<1>(), hidden)) return 0;
    }
    if (!bytes.prepare(used, fields)) return 0;
    auto copy = [&](Str src, Str& dst, range_int<0, kMaxHideFieldCount> field) {
        const auto length = field.at(bytes.lengths);
        const auto offset = field.at(bytes.offsets);
        range_int<0, sizeof(response_policy_bytes)> slot;
        char* out = slot.try_set(offset.value()) ? response_policy_bytes + slot.index()
                                                 : response_policy_bytes + offset.index();
        copy_policy_bytes(out, src.ptr, length);
        dst = {out, length.value()};
    };
    auto& dst = slot.at(response_policies);
    dst.version = policy.version;
    dst.framing = policy.framing;
    dst.connection = policy.connection;
    dst.date = policy.date;
    dst.head_mode = policy.head_mode;
    dst.header_order = policy.header_order;
    dst.header_names = policy.header_names;
    dst.connection_header = policy.connection_header;
    dst.status_reason = policy.status_reason;
    copy(policy.server, dst.server, range_constant<0>());
    dst.hide_header_count = policy.hide_header_count;
    h = range_constant<0>();
    while (h < hidden.value()) {
        range_int<0, kMaxResponsePolicyHideHeaders> index;
        if (!index.try_set(h.value())) return 0;
        copy(
            index.at(policy.hide_headers), index.at(dst.hide_headers), index + range_constant<1>());
        if (!h.try_set_at_most(h + range_constant<1>(), hidden)) return 0;
    }
    response_policy_bytes_used = bytes.end.to<NativeMetadataSize>();
    const auto id = slot + range_constant<1>();
    response_policy_count = id.to<NativeMetadataSize>();
    return id.to<u16>();
}

u16 RouteConfig::add_failure_policy(const ForwardFailurePolicySpec& policy) {
    if (!forward_failure_policy_table_spec_valid(policy)) return 0;
    using Bytes = range_int<0, __int128_t{kFailurePolicyBytesPoolBytes} + 1>;
    range_int<0, __int128_t{kMaxForwardFailurePolicies} + 1> count;
    Bytes used;
    if (!count.try_set(failure_policy_count) || !used.try_set(failure_policy_bytes_used)) return 0;
    range_int<0, kMaxForwardFailurePolicies> slot;
    range_int<0, __int128_t{kMaxForwardFailurePolicies} + 1> i;
    while (i < count.value()) {
        if (!slot.try_set(i.value())) return 0;
        const auto id = (slot + range_constant<1>()).to<u16>();
        if (forward_failure_policy_spec_equal(slot.at(failure_policies), policy)) return id;
        if (!i.try_set_at_most(i + range_constant<1>(), count)) return 0;
    }
    const Str fields[] = {policy.reason, policy.content_type, policy.server, policy.body};
    PolicyBytePlan<kFailurePolicyBytesPoolBytes, 4> bytes;
    if (!slot.try_set(count.value()) || !bytes.prepare(used, fields)) return 0;
    auto& dst = slot.at(failure_policies);
    dst.version = policy.version;
    dst.status_code = policy.status_code;
    dst.date = policy.date;
    dst.connection = policy.connection;
    dst.head_mode = policy.head_mode;
    dst.header_order = policy.header_order;
    Str* const destinations[] = {&dst.reason, &dst.content_type, &dst.server, &dst.body};
    bytes.copy<false>(failure_policy_bytes, fields, destinations);
    failure_policy_bytes_used = bytes.end.template to<NativeMetadataSize>();
    const auto id = slot + range_constant<1>();
    failure_policy_count = id.to<NativeMetadataSize>();
    return id.to<u16>();
}

u16 RouteConfig::add_policy_bundle(u16 response_policy_id,
                                   u16 failure_policy_id,
                                   u16 timeout_failure_policy_id,
                                   u8 response_read_timeout_seconds,
                                   ForwardResponseBufferingMode response_buffering) {
    if ((response_policy_id != 0 && !response_policy_id_is_valid(response_policy_id)) ||
        (failure_policy_id != 0 && !failure_policy_id_is_valid(failure_policy_id)) ||
        (response_read_timeout_seconds != 0 &&
         !response_read_timeout_seconds_valid(response_read_timeout_seconds)) ||
        !forward_response_buffering_mode_valid(response_buffering) ||
        (response_read_timeout_seconds == 0 && failure_policy_id == 0) ||
        // `header_order: .upstream` is ordinary-forward-only (see
        // analyze.cc and compile_to_config.h): it never carries response
        // read timing, response buffering, or a timeout failure policy.
        // Repeat that invariant here so a native caller building a
        // RouteConfig directly (bypassing RIR compilation) cannot publish
        // a bundle the deadline/buffering helpers assume never exists.
        (response_policy_id != 0 &&
         response_policies[range_int{response_policy_id}.template to<i64>() - 1].header_order ==
             ResponsePolicyHeaderOrder::Upstream &&
         (response_read_timeout_seconds != 0 ||
          response_buffering != ForwardResponseBufferingMode::None ||
          timeout_failure_policy_id != 0)) ||
        // Envoy H1 status 503 / header_order: .lengthTypeDateServer is
        // ordinary connect-failure-only (see analyze.cc and
        // compile_to_config.h): the runtime's response-read-deadline
        // preflight hard-requires the default failure policy's status to
        // be 502 and closes the downstream connection on mismatch, so
        // repeat that invariant here too.
        (failure_policy_id != 0 &&
         failure_policies[range_int{failure_policy_id}.template to<i64>() - 1].header_order ==
             FailurePolicyHeaderOrder::LengthTypeDateServer &&
         response_read_timeout_seconds != 0))
        return 0;
    if (timeout_failure_policy_id != 0) {
        if (response_policy_id == 0 || failure_policy_id == 0 ||
            !timeout_failure_policy_id_is_valid(timeout_failure_policy_id))
            return 0;
        const bool response_suppress =
            response_policies[range_int{response_policy_id}.template to<i64>() - 1].head_mode ==
            ResponsePolicyHeadMode::SuppressBody;
        const bool failure_suppress =
            failure_policies[range_int{failure_policy_id}.template to<i64>() - 1].head_mode ==
            FailurePolicyHeadMode::SuppressBody;
        const bool timeout_suppress =
            failure_policies[range_int{timeout_failure_policy_id}.template to<i64>() - 1]
                .head_mode == FailurePolicyHeadMode::SuppressBody;
        if (response_suppress != failure_suppress || failure_suppress != timeout_suppress) return 0;
    }
    if (response_buffering != ForwardResponseBufferingMode::None &&
        (!forward_response_buffering_uses_content_length_machinery(response_buffering) ||
         !response_read_timeout_seconds_valid(response_read_timeout_seconds) ||
         response_policy_id == 0 || failure_policy_id == 0 || timeout_failure_policy_id == 0 ||
         !complete_content_length_buffering_policies_valid(
             response_policies[range_int{response_policy_id}.template to<i64>() - 1],
             failure_policies[range_int{failure_policy_id}.template to<i64>() - 1],
             failure_policies[range_int{timeout_failure_policy_id}.template to<i64>() - 1])))
        return 0;
    range_int<0, __int128_t{kMaxForwardPolicyBundles} + 1> count;
    if (!count.try_set(policy_bundle_count)) return 0;
    range_int<0, kMaxForwardPolicyBundles> slot;
    range_int<0, __int128_t{kMaxForwardPolicyBundles} + 1> i;
    while (i < count.value()) {
        if (!slot.try_set(i.value())) return 0;
        const auto& prior = slot.at(policy_bundles);
        if (prior.response_policy_id == response_policy_id &&
            prior.failure_policy_id == failure_policy_id &&
            prior.timeout_failure_policy_id == timeout_failure_policy_id &&
            prior.response_read_timeout_seconds == response_read_timeout_seconds &&
            prior.response_buffering == response_buffering)
            return (slot + range_constant<1>()).to<u16>();
        if (!i.try_set_at_most(i + range_constant<1>(), count)) return 0;
    }
    if (!slot.try_set(count.value())) return 0;
    slot.at(policy_bundles) = {response_policy_id,
                               failure_policy_id,
                               timeout_failure_policy_id,
                               response_read_timeout_seconds,
                               response_buffering};
    const auto id = slot + range_constant<1>();
    policy_bundle_count = id.to<NativeMetadataSize>();
    return id.to<u16>();
}

bool RouteConfig::forward_policy_tables_valid() const {
    using Responses = checked_index_range<kMaxResponsePolicies>;
    using Failures = checked_index_range<kMaxForwardFailurePolicies>;
    using Bundles = checked_index_range<kMaxForwardPolicyBundles>;
    using HiddenHeaders = checked_index_range<kMaxResponsePolicyHideHeaders>;
    Responses responses;
    Failures failures;
    Bundles bundles;
    if (!Responses::try_make(response_policy_count, &responses) ||
        !Failures::try_make(failure_policy_count, &failures) ||
        !Bundles::try_make(policy_bundle_count, &bundles) ||
        response_policy_bytes_used > kResponsePolicyBytesPoolBytes ||
        failure_policy_bytes_used > kFailurePolicyBytesPoolBytes)
        return false;
    auto response_owned = [&](Str v) {
        return pool_bytes_owned(response_policy_bytes, response_policy_bytes_used, v);
    };
    auto failure_owned = [&](Str v) {
        return pool_bytes_owned(failure_policy_bytes, failure_policy_bytes_used, v);
    };
    // Ownership first: a hand-built config may carry dangling or unmapped
    // views, and the byte-level validators below dereference them.
    for (const auto index : responses) {
        const auto& p = index.at(response_policies);
        HiddenHeaders hidden;
        if (!HiddenHeaders::try_make(p.hide_header_count, &hidden) || !response_owned(p.server))
            return false;
        for (const auto header : hidden) {
            if (!response_owned(header.at(p.hide_headers))) return false;
        }
        if (!response_policy_spec_valid(p)) return false;
    }
    for (const auto index : failures) {
        const auto& p = index.at(failure_policies);
        if (!failure_owned(p.reason) || !failure_owned(p.content_type) ||
            !failure_owned(p.server) || !failure_owned(p.body) ||
            !forward_failure_policy_table_spec_valid(p))
            return false;
    }
    // Every referenced spec is now fully valid, so the admitted checks in
    // policy_bundle_id_is_valid() decide exactly what the full ones would.
    for (const auto index : bundles) {
        if (!policy_bundle_id_is_valid((index + range_constant<1>()).to<u16>())) return false;
    }
    return true;
}

u16 RouteConfig::add_target_transform(const ForwardTargetTransformSpec& spec) {
    if (!forward_target_transform_spec_valid(spec)) return 0;
    using PoolBytes = range_int<0, __int128_t{kForwardTargetTransformBytes} + 1>;
    using PrefixBytes = range_int<0, __int128_t{kMaxForwardTargetTransformPrefixLen} + 1>;
    range_int<0, __int128_t{kMaxForwardTargetTransforms} + 1> count;
    PoolBytes used;
    if (!count.try_set(target_transform_count) || !used.try_set(target_transform_bytes_used))
        return 0;
    range_int<0, kMaxForwardTargetTransforms> slot;
    range_int<0, __int128_t{kMaxForwardTargetTransforms} + 1> i;
    while (i < count.value()) {
        if (!slot.try_set(i.value())) return 0;
        if (forward_target_transform_spec_equal(slot.at(target_transforms), spec))
            return (slot + range_constant<1>()).to<u16>();
        if (!i.try_set_at_most(i + range_constant<1>(), count)) return 0;
    }
    PrefixBytes strip, replacement;
    PoolBytes middle, end;
    if (!slot.try_set(count.value()) || !strip.try_set(spec.strip_prefix.len.value()) ||
        !replacement.try_set(spec.replace_prefix.len.value()) ||
        !middle.try_set((used + strip).value()) || !end.try_set((middle + replacement).value()))
        return 0;
    auto copy = [&](Str src, PrefixBytes length, PoolBytes cursor, Str& dst) {
        const auto slot = cursor.min(range_constant<sizeof(target_transform_bytes) - 1>());
        char* out = target_transform_bytes + slot.index();
        copy_policy_bytes(out, src.ptr, length);
        dst = {out, length.value()};
    };
    auto& dst = slot.at(target_transforms);
    copy(spec.strip_prefix, strip, used, dst.strip_prefix);
    copy(spec.replace_prefix, replacement, middle, dst.replace_prefix);
    dst.mode = spec.mode;
    target_transform_bytes_used = end.to<NativeMetadataSize>();
    const auto id = slot + range_constant<1>();
    target_transform_count = id.to<NativeMetadataSize>();
    return id.to<u16>();
}

u16 RouteConfig::add_redirect_policy(const RedirectPolicySpec& policy) {
    using Bytes = range_int<0, __int128_t{kRedirectPolicyBytesPoolBytes} + 1>;
    range_int<0, __int128_t{kMaxRedirectPolicies} + 1> count;
    Bytes used;
    if (!count.try_set(redirect_policy_count) || !used.try_set(redirect_policy_bytes_used))
        return 0;
    if (!redirect_policy_spec_valid(policy)) return 0;
    range_int<0, kMaxRedirectPolicies> slot;
    range_int<0, __int128_t{kMaxRedirectPolicies} + 1> i;
    while (i < count.value()) {
        if (!slot.try_set(i.value())) return 0;
        const auto id = (slot + range_constant<1>()).to<u16>();
        if (!redirect_policy_strings_are_owned(slot.at(redirect_policies))) return 0;
        if (redirect_policy_spec_equal(slot.at(redirect_policies), policy)) return id;
        if (!i.try_set_at_most(i + range_constant<1>(), count)) return 0;
    }
    const Str fields[] = {policy.reason,
                          policy.server,
                          policy.content_type,
                          policy.static_authority,
                          policy.target_path,
                          policy.body};
    PolicyBytePlan<kRedirectPolicyBytesPoolBytes, 6> bytes;
    if (!slot.try_set(count.value()) || !bytes.prepare(used, fields)) return 0;
    auto& dst = slot.at(redirect_policies);
    dst.scheme = policy.scheme;
    dst.authority = policy.authority;
    dst.port = policy.port;
    dst.path = policy.path;
    dst.query = policy.query;
    dst.date = policy.date;
    dst.connection = policy.connection;
    dst.header_order = policy.header_order;
    dst.status_code = policy.status_code;
    Str* const destinations[] = {&dst.reason,
                                 &dst.server,
                                 &dst.content_type,
                                 &dst.static_authority,
                                 &dst.target_path,
                                 &dst.body};
    bytes.copy<false>(redirect_policy_bytes, fields, destinations);
    redirect_policy_bytes_used = bytes.end.template to<NativeMetadataSize>();
    const auto id = slot + range_constant<1>();
    redirect_policy_count = id.to<NativeMetadataSize>();
    return id.to<u16>();
}

bool RouteConfig::add_redirect_policy_table(const RedirectPolicySpec* specs, u32 count) {
    if (redirect_policy_count != 0 || redirect_policy_bytes_used != 0 ||
        !redirect_policy_table_valid(specs, count))
        return false;
    range_int<0, __int128_t{kMaxRedirectPolicies} + 1> length;
    if (!length.try_set(count)) return false;
    using Plan = PolicyBytePlan<kRedirectPolicyBytesPoolBytes, 6>;
    Plan plans[kMaxRedirectPolicies];
    Plan::Offset end;
    range_int<0, __int128_t{kMaxRedirectPolicies} + 1> i;
    while (i < length.value()) {
        range_int<0, kMaxRedirectPolicies> index;
        if (!index.try_set(i.value())) return false;
        const auto& src = specs[index.index()];
        const Str fields[] = {src.reason,
                              src.server,
                              src.content_type,
                              src.static_authority,
                              src.target_path,
                              src.body};
        auto& plan = index.at(plans);
        if (!plan.prepare(end, fields)) return false;
        end = plan.end;
        if (!i.try_set_at_most(i + range_constant<1>(), length)) return false;
    }
    range_int<0, kMaxRedirectPolicies> index;
    while (index < length.value()) {
        const auto& src = specs[index.index()];
        auto& dst = index.at(redirect_policies);
        dst.scheme = src.scheme;
        dst.authority = src.authority;
        dst.port = src.port;
        dst.path = src.path;
        dst.query = src.query;
        dst.date = src.date;
        dst.connection = src.connection;
        dst.header_order = src.header_order;
        dst.status_code = src.status_code;
        const Str fields[] = {src.reason,
                              src.server,
                              src.content_type,
                              src.static_authority,
                              src.target_path,
                              src.body};
        Str* const destinations[] = {&dst.reason,
                                     &dst.server,
                                     &dst.content_type,
                                     &dst.static_authority,
                                     &dst.target_path,
                                     &dst.body};
        index.at(plans).copy<false>(redirect_policy_bytes, fields, destinations);
        if (!index.try_set((index + range_constant<1>()).value())) break;
    }
    redirect_policy_bytes_used = end.to<NativeMetadataSize>();
    redirect_policy_count = length.to<NativeMetadataSize>();
    return true;
}

[[nodiscard]] core::Expected<i64, Error> RouteConfig::add_upstream(const char* name,
                                                                   IPv4AddressBits ip,
                                                                   u16 port) {
    range_int<0, kMaxUpstreams> index;
    if (!index.try_set(upstream_count))
        return core::make_unexpected(Error::make(ENOSPC, Error::Source::RouteTable));
    auto& upstream = index.at(upstreams);
    upstream.set_name(name);
    upstream.set_addr(ip, port);
    upstream_count = (index + range_constant<1>()).to<NativeMetadataSize>();
    return index.value();
}

bool RouteConfig::dispatch_accepts_path_shape(const char* path) const {
    if (!path) return false;
    range_int<0, RouteEntry::kMaxPathLen> length;
    while (path[length.index()]) {
        if (!length.try_set((length + range_constant<1>()).value())) return false;
    }
    if (!path_has_param_segment(Str{path, length})) return true;
    return dispatch_kind() == DispatchKind::SegmentTrie;
}

bool RouteConfig::param_count_fits(const char* path) const {
    if (!path) return false;
    range_int<0, __int128_t{kMaxRouteParams} + 1> count;
    range_int<0, RouteEntry::kMaxPathLen> i;
    bool at_start = true;
    while (path[i.index()]) {
        if (path[i.index()] == '/') {
            at_start = true;
        } else {
            if (at_start && path[i.index()] == ':' &&
                !count.try_set((count + range_constant<1>()).value()))
                return false;
            at_start = false;
        }
        if (!i.try_set((i + range_constant<1>()).value())) return false;
    }
    return true;
}

}  // namespace rut
