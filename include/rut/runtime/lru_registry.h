#pragma once

#include "rut/runtime/lru_reclaim.h"
#include "rut/runtime/lru_table.h"
#include "rut/runtime/route_table.h"

namespace rut {

// Writers serialize activation. Readers use a bounded seqlock snapshot and
// compare the complete descriptor in their pinned, immutable configuration.
struct LruRegistry {
    std::atomic_flag writer_lock = ATOMIC_FLAG_INIT;
    std::atomic<u64> generation{0};  // odd while publishing, even otherwise
    std::atomic<u64> config_identity{0};
    uintptr_t owner = 0;  // guarded by writer_lock
};

[[nodiscard]] inline LruRegistry& lru_registry() {
    static LruRegistry registry;
    return registry;
}
inline void lru_registry_lock(LruRegistry& registry) {
    while (registry.writer_lock.test_and_set(std::memory_order_acquire)) {
    }
}
inline void lru_registry_unlock(LruRegistry& registry) {
    registry.writer_lock.clear(std::memory_order_release);
}
inline void lru_registry_set_locked(LruRegistry& registry, u64 identity, const void* owner) {
    range_int<0, __int128_t{INT64_MAX} - 1> current;
    if (!current.try_set(registry.generation.load(std::memory_order_relaxed)))
        RUT_TRAP("LRU generation exhausted");
    registry.generation.store((current + range_constant<1>()).to_u64(), std::memory_order_seq_cst);
    registry.config_identity.store(identity, std::memory_order_seq_cst);
    registry.owner = reinterpret_cast<uintptr_t>(owner);
    registry.generation.store((current + range_constant<2>()).to_u64(), std::memory_order_seq_cst);
}
inline void lru_registry_publish_config(const RouteConfig& config, const void* owner) {
    if (!config.validate_lru_instances() || config.http_cache_identity == 0) return;
    auto& registry = lru_registry();
    lru_registry_lock(registry);
    if (registry.owner != reinterpret_cast<uintptr_t>(owner) ||
        registry.config_identity.load(std::memory_order_relaxed) != config.http_cache_identity)
        lru_registry_set_locked(registry, config.http_cache_identity, owner);
    lru_registry_unlock(registry);
    lru_reclaim_retired();
}
[[nodiscard]] inline bool lru_registry_unpublish_if_owner(const void* owner) {
    if (!owner) return false;
    auto& registry = lru_registry();
    lru_registry_lock(registry);
    const bool matches = registry.owner == reinterpret_cast<uintptr_t>(owner);
    if (matches) lru_registry_set_locked(registry, 0, nullptr);
    lru_registry_unlock(registry);
    if (matches) lru_reclaim_retired();
    return matches;
}

[[nodiscard]] inline bool lru_registry_lookup(const RouteConfig& config,
                                              i64 index,
                                              const char* name,
                                              i64 name_len,
                                              const LruSpec& spec,
                                              u64* generation) {
    range_int<0, RouteConfig::kMaxLruInstances> slot;
    range_int<1, sizeof(RouteConfig::LruInstanceEntry::name)> length;
    if (!name || !generation || !slot.try_set(index) ||
        slot.value() >= range_int{config.lru_instance_count}.value() || !length.try_set(name_len))
        return false;
    const auto& e = slot.at(config.lru_instances);
    if (e.name_len != length.to<decltype(e.name_len)>() ||
        memcmp(e.name, name, length.to_u64()) != 0 || range_int{e.capacity} != spec.capacity ||
        e.ttl_us != spec.ttl_us || range_int{e.max_key_bytes} != spec.max_key_bytes ||
        range_int{e.max_value_bytes} != spec.max_value_bytes)
        return false;
    auto& registry = lru_registry();
    for (range_int<0, 4> attempt; attempt < 3; ++attempt) {
        const u64 before = registry.generation.load(std::memory_order_seq_cst);
        if (before == 0 || (before & 1u) != 0) continue;
        const u64 identity = registry.config_identity.load(std::memory_order_seq_cst);
        const u64 after = registry.generation.load(std::memory_order_seq_cst);
        if (before != after) continue;
        if (identity == 0 || identity != config.http_cache_identity) return false;
        *generation = before;
        return true;
    }
    return false;
}

}  // namespace rut
