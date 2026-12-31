#pragma once

#include "rut/common/range_int.h"
#include "rut/common/types.h"
#include <atomic>

#include <sys/mman.h>

// Gauge substrate — per-shard exact indexed in-flight concurrency counter
// (docs/state-types.md D3, eBPF BPF_MAP_TYPE_ARRAY model).
//
// No hashing, no eviction, present from creation:
//   - mmap-preallocated i64[capacity] array per shard (zero-initialized).
//   - acquire(slot, limit) increments slots[slot] iff 0 <= slot < capacity and
//     slots[slot] < limit, binding a value-only lease token to ConnectionBase
//     so runtime request-completion / cancel / disconnect hooks release the
//     slot exactly once without `defer` syntax.
//   - get(slot) returns the current in-flight count (or false if out of range).
namespace rut {

struct GaugeLeaseToken {
    i64 instance = 0;
    u64 identity = 0;
    u64 birth_generation = 0;
    i64 slot = 0;
    i64 stream_id = 0;
};

using GaugeLeaseReleaseFn = void (*)(i64 instance, u64 identity, u64 birth_generation, i64 slot);

[[nodiscard]] inline std::atomic<GaugeLeaseReleaseFn>& gauge_lease_release_hook() {
    static std::atomic<GaugeLeaseReleaseFn> hook{nullptr};
    return hook;
}

inline void register_gauge_lease_release_hook(GaugeLeaseReleaseFn fn) {
    gauge_lease_release_hook().store(fn, std::memory_order_release);
}

inline void release_gauge_lease_token(const GaugeLeaseToken& token) {
    const GaugeLeaseReleaseFn fn = gauge_lease_release_hook().load(std::memory_order_acquire);
    if (fn != nullptr) fn(token.instance, token.identity, token.birth_generation, token.slot);
}

struct GaugeTable {
    static constexpr i64 kMaxCapacity = 65536;  // 64K slots = 512 KiB/instance/shard
    static constexpr i64 kMaxMappedBytes = kMaxCapacity * 8;

    using SlotCount = range_int<0, kMaxCapacity + 1>;
    using MappedBytes = range_int<0, kMaxMappedBytes + 1>;

    i64* slots = nullptr;
    SlotCount capacity;
    MappedBytes mapped_bytes;

    [[nodiscard]] bool init(i64 requested_capacity) {
        destroy();
        if (requested_capacity <= 0 || requested_capacity > kMaxCapacity) return false;
        SlotCount cap;
        if (!cap.try_set(requested_capacity)) return false;
        const auto bytes = cap.scaled_by<8>();
        MappedBytes checked_bytes;
        size_t native_size = 0;
        if (!checked_bytes.try_set(bytes.value()) || !checked_bytes.try_to_unsigned(&native_size))
            return false;
        void* mem = ::mmap(
            nullptr, native_size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (mem == MAP_FAILED) return false;
        slots = reinterpret_cast<i64*>(mem);
        capacity = cap;
        mapped_bytes = checked_bytes;
        return true;
    }

    void destroy() {
        if (slots != nullptr) {
            size_t native_size = 0;
            if (mapped_bytes.try_to_unsigned(&native_size)) ::munmap(slots, native_size);
        }
        slots = nullptr;
        capacity = {};
        mapped_bytes = {};
    }

    [[nodiscard]] bool get(i64 slot_idx, i64* out) const {
        if (slots == nullptr || out == nullptr || slot_idx < 0 || slot_idx >= capacity.value())
            return false;
        SlotCount idx;
        if (!idx.try_set(slot_idx)) return false;
        *out = slots[idx.index()];
        return true;
    }

    [[nodiscard]] bool try_acquire(i64 slot_idx, i64 limit) {
        if (slots == nullptr || slot_idx < 0 || slot_idx >= capacity.value() || limit <= 0)
            return false;
        SlotCount idx;
        if (!idx.try_set(slot_idx)) return false;
        i64& cur = slots[idx.index()];
        if (cur >= limit) return false;
        range_int<0, INT64_MAX> current;
        if (!current.try_set(cur)) return false;
        cur = (current + range_constant<1>()).value();
        return true;
    }

    void release(i64 slot_idx) {
        if (slots == nullptr || slot_idx < 0 || slot_idx >= capacity.value()) return;
        SlotCount idx;
        if (!idx.try_set(slot_idx)) return;
        i64& cur = slots[idx.index()];
        range_int<1, __int128_t{INT64_MAX} + 1> current;
        if (current.try_set(cur)) cur = (current - range_constant<1>()).value();
    }
};

struct GaugeRegistry {
    static constexpr i64 kMaxInstances = 8;
    std::atomic<u64> generation{0};  // 0 = never published; odd = publishing
    std::atomic<i64> count{0};
    std::atomic<i64> capacities[kMaxInstances]{};
    std::atomic<u64> identities[kMaxInstances]{};
    std::atomic<u64> birth_generations[kMaxInstances]{};
    std::atomic<uintptr_t> owner{0};
    std::atomic_flag writer_lock = ATOMIC_FLAG_INIT;
};

[[nodiscard]] inline GaugeRegistry& gauge_registry() {
    static GaugeRegistry reg;
    return reg;
}

[[nodiscard]] inline u64 gauge_instance_identity(const char* name, i64 name_len) {
    ModularBits<u64> h{0xCBF29CE484222325ull};
    range_int<0, __int128_t{INT64_MAX} + 1> len;
    if (!name || !len.try_set(name_len)) return h.bits() == 0 ? 1 : h.bits();
    for (range_int<0, __int128_t{INT64_MAX} + 1> i; i.value() < len.value(); ++i) {
        h ^= ModularBits<u64>{byte_value(name[i.index()])};
        h *= ModularBits<u64>{0x100000001B3ull};
    }
    return h.bits() == 0 ? 1 : h.bits();
}

inline void gauge_registry_lock_writer(GaugeRegistry& reg) {
    while (reg.writer_lock.test_and_set(std::memory_order_acquire)) {
    }
}

inline void gauge_registry_unlock_writer(GaugeRegistry& reg) {
    reg.writer_lock.clear(std::memory_order_release);
}

inline void gauge_registry_publish_locked(GaugeRegistry& reg,
                                          const i64* capacities,
                                          const u64* identities,
                                          i64 count,
                                          const void* owner,
                                          const u64* preserved_births = nullptr) {
    if (count < 0 || (count != 0 && (!capacities || !identities))) return;
    if (count > GaugeRegistry::kMaxInstances) count = GaugeRegistry::kMaxInstances;
    const u64 prev_gen = reg.generation.fetch_add(1, std::memory_order_acq_rel);
    const u64 next_gen = (ModularBits<u64>{prev_gen} + ModularBits<u64>{2}).bits();
    const i64 old_count = reg.count.load(std::memory_order_relaxed);
    i64 old_capacities[GaugeRegistry::kMaxInstances] = {};
    u64 old_identities[GaugeRegistry::kMaxInstances] = {};
    u64 old_births[GaugeRegistry::kMaxInstances] = {};
    for (range_int<0, GaugeRegistry::kMaxInstances + 1> i; i.value() < old_count; ++i) {
        range_int<0, GaugeRegistry::kMaxInstances> slot;
        if (!slot.try_set(i.value())) break;
        slot.at(old_capacities) = slot.at(reg.capacities).load(std::memory_order_relaxed);
        slot.at(old_identities) = slot.at(reg.identities).load(std::memory_order_relaxed);
        slot.at(old_births) = slot.at(reg.birth_generations).load(std::memory_order_relaxed);
    }
    for (range_int<0, GaugeRegistry::kMaxInstances + 1> i; i.value() < count; ++i) {
        range_int<0, GaugeRegistry::kMaxInstances> slot;
        if (!slot.try_set(i.value())) break;
        u64 birth = next_gen;
        if (preserved_births != nullptr) {
            birth = preserved_births[slot.index()];
        } else {
            for (range_int<0, GaugeRegistry::kMaxInstances + 1> old; old.value() < old_count;
                 ++old) {
                range_int<0, GaugeRegistry::kMaxInstances> old_slot;
                if (!old_slot.try_set(old.value())) break;
                if (old_slot.at(old_identities) == identities[slot.index()] &&
                    old_slot.at(old_capacities) == capacities[slot.index()]) {
                    birth = old_slot.at(old_births);
                    break;
                }
            }
        }
        slot.at(reg.birth_generations).store(birth, std::memory_order_relaxed);
        slot.at(reg.capacities).store(capacities[slot.index()], std::memory_order_relaxed);
        slot.at(reg.identities).store(identities[slot.index()], std::memory_order_relaxed);
    }
    reg.count.store(count, std::memory_order_relaxed);
    reg.owner.store(reinterpret_cast<uintptr_t>(owner), std::memory_order_relaxed);
    reg.generation.store(next_gen, std::memory_order_release);
}

inline void gauge_registry_publish(const i64* capacities,
                                   const u64* identities,
                                   i64 count,
                                   const void* owner = nullptr,
                                   const u64* preserved_births = nullptr) {
    auto& reg = gauge_registry();
    gauge_registry_lock_writer(reg);
    gauge_registry_publish_locked(reg, capacities, identities, count, owner, preserved_births);
    gauge_registry_unlock_writer(reg);
}

[[nodiscard]] inline bool gauge_registry_unpublish_if_owner(const void* owner) {
    if (owner == nullptr) return false;
    auto& reg = gauge_registry();
    gauge_registry_lock_writer(reg);
    if (reg.owner.load(std::memory_order_relaxed) != reinterpret_cast<uintptr_t>(owner)) {
        gauge_registry_unlock_writer(reg);
        return false;
    }
    gauge_registry_publish_locked(reg, nullptr, nullptr, 0, nullptr);
    gauge_registry_unlock_writer(reg);
    return true;
}

}  // namespace rut
