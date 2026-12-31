#pragma once

#include "rut/common/range_int.h"
#include "rut/common/types.h"
#include "safecpp/checked_index_range.h"
#include <atomic>

#include <sys/mman.h>
#ifdef __APPLE__
#include <stdlib.h>
#else
#include <sys/random.h>
#endif
#include <time.h>

// Cache<K, i64> substrate — per-shard lossy per-key state slots
// (docs/language-card.md, Cache section). This is deliberately NOT a general hash map:
// under fixed capacity a colliding `set` may evict a neighbor at any
// occupancy, so a miss on `get` means "never seen OR evicted" and callers
// must treat the two identically (the .rut surface enforces this via the
// Optional return — there is no way to skip the miss branch).
//
// Organization: 4-way set-associative, one set = 4 × 16 B slots = exactly
// one cache line, so lookup/update touch a single line — the same cost as
// direct mapping — while two hot keys resetting each other ("ping-pong",
// which for rate limiting is a bypass) needs a five-way pile-up instead of
// a birthday collision. Victim on a full set: the min-value slot — for
// GCRA the smallest tat is the most-idle key, for packed sliding windows
// the smallest value is the oldest window; deterministic and metadata-free.
//
// The key mix is seeded per process (getrandom at first publish) so an
// attacker cannot precompute colliding key sets — a hash-flood defense,
// not an optimization.
namespace rut {

struct CacheTable {
    struct KeyHash {
        u64 value;

        friend constexpr bool operator==(KeyHash, KeyHash) = default;
    };
    static constexpr KeyHash kEmptyHash{0};

    struct Slot {
        KeyHash key_hash;
        i64 value;
    };
    static constexpr i64 kWays = 4;  // set = 64 B = one cache line
    // Keep the existing mapping limit. A computed capacity of 2^32 is valid
    // for rounding, but cannot be used to initialize a table.
    static constexpr i64 kMappedSlotEnd = 0x1'0000'0000LL;
    using SlotCount = range_int<0, kMappedSlotEnd>;
    using SetCount = range_int<0, kMappedSlotEnd / kWays>;
    using RoundedCapacity = range_int<0, kMappedSlotEnd + 1>;

    Slot* slots = nullptr;  // mmap'd; value-zeroed = all-empty
    SlotCount slot_count;   // power of two, >= kWays, or zero when empty
    SetCount set_count;     // slot_count / kWays
    u64 seed = 0;

    // capacity == slot count, rounded UP to the next power of two (min 4).
    // Provisioning headroom (e.g. 2× the expected key count) is the
    // declarer's job — the table never grows.
    // Zero denotes a request outside the supported range. Rounding may yield 2^32.
    [[nodiscard]] static constexpr RoundedCapacity round_capacity(i64 requested) {
        SlotCount input;
        if (!input.try_set(requested)) return {};
        const auto count = input.max(range_constant<kWays>()) - range_constant<1>();
        u64 bits = count.to_u64();
        bits |= shift_right_bits<1>(bits);
        bits |= shift_right_bits<2>(bits);
        bits |= shift_right_bits<4>(bits);
        bits |= shift_right_bits<8>(bits);
        bits |= shift_right_bits<16>(bits);
        return bounded_remainder<kMappedSlotEnd>(bits) + range_constant<1>();
    }

    [[nodiscard]] bool init(i64 requested_capacity, u64 mix_seed) {
        destroy();
        const auto rounded = round_capacity(requested_capacity);
        SlotCount count;
        if (rounded == 0 || !count.try_set(rounded.value())) return false;
        const auto bytes = count.scaled_by<sizeof(Slot)>();
        size_t native_size = 0;
        if (!bytes.try_to_unsigned(&native_size)) return false;
        void* mem = ::mmap(
            nullptr, native_size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (mem == MAP_FAILED) return false;
        slots = static_cast<Slot*>(mem);
        slot_count = count;
        set_count = count.divided_by<kWays>();
        seed = mix_seed;
        return true;
    }

    void destroy() {
        if (slots != nullptr) {
            size_t native_size = 0;
            const auto bytes = slot_count.scaled_by<sizeof(Slot)>();
            if (bytes.try_to_unsigned(&native_size)) ::munmap(slots, native_size);
        }
        slots = nullptr;
        slot_count = {};
        set_count = {};
    }

    // Seeded multiply-mix (splitmix64 finalizer shape). Forced non-zero so
    // 0 stays the empty-slot sentinel.
    [[nodiscard]] static u64 mix(u64 key, u64 mix_seed) {
        ModularBits<u64> h =
            ModularBits<u64>{key ^ mix_seed} * ModularBits<u64>{0x9E3779B97F4A7C15ull};
        h ^= h.shift_right<29>();
        h *= ModularBits<u64>{0xBF58476D1CE4E5B9ull};
        h ^= h.shift_right<32>();
        return h.bits() == 0 ? 1 : h.bits();
    }

    [[nodiscard]] KeyHash hash_key(u64 key) const { return KeyHash{mix(key, seed)}; }

    [[nodiscard]] auto set_index(KeyHash hash) const {
        // Adding 2^32 keeps the mask nonnegative without changing its low bits.
        // Taking the low 32 bits also preserves the empty table's all-ones mask.
        const auto mask = (set_count - range_constant<1>()) + range_constant<kMappedSlotEnd>();
        return bounded_remainder<kMappedSlotEnd>(hash.value & mask.to_u64());
    }

    [[nodiscard]] bool get(u64 key, i64* out) const {
        if (slots == nullptr) return false;
        const KeyHash hash = hash_key(key);
        Slot* set = slots + set_index(hash).scaled_by<kWays>().index();
        for (::safecpp::range_int<0, __int128_t{kWays} + 1> w; w < kWays; ++w) {
            if (set[w.index()].key_hash == hash) {
                *out = set[w.index()].value;
                return true;
            }
        }
        return false;
    }

    void set(u64 key, i64 value) {
        if (slots == nullptr) return;
        const KeyHash hash = hash_key(key);
        Slot* set = slots + set_index(hash).scaled_by<kWays>().index();
        i64 victim = 0;
        for (::safecpp::range_int<0, __int128_t{kWays} + 1> w; w < kWays; ++w) {
            if (set[w.index()].key_hash == hash) {  // match → update in place
                set[w.index()].value = value;
                return;
            }
            if (set[w.index()].key_hash == kEmptyHash) {  // empty → insert
                set[w.index()].key_hash = hash;
                set[w.index()].value = value;
                return;
            }
            if (set[w.index()].value < set[victim].value) victim = w.value();
        }
        // Full set → evict the min-value slot (most-idle under GCRA tats,
        // oldest window under packed sliding windows).
        set[victim].key_hash = hash;
        set[victim].value = value;
    }
};

// Process-global descriptors for the declared Cache instances. Published by
// the loader after a config compiles; each shard thread lazily (re)builds
// its thread_local tables against these on first touch.
//
// Ordering contract: publish stores seed, identities, capacities and count
// first, then release-stores `generation`; readers acquire-load `generation`
// FIRST, so a reader that observes a generation observes every descriptor
// published with it (never a nonzero count with a zero seed or a stale
// capacity). The generation also gives thread-local tables an invalidation
// signal: on a new generation each shard drops tables whose instance
// disappeared, changed identity (rename/reorder), or changed capacity —
// state persists across reloads only for declarations that stayed
// identical, and stale tables are unmapped instead of leaking.
struct CacheRegistry {
    static constexpr u32 kMaxInstances = 8;
    // Seqlock protocol: publish makes generation ODD (in progress) before
    // touching any descriptor, EVEN when done. Readers retry while odd or
    // while it changed across their descriptor reads — a reader can never
    // pair a generation with another publish's half-written descriptors.
    std::atomic<u32> generation{0};  // 0 = never published; odd = publishing
    std::atomic<i64> count{0};
    std::atomic<i64> capacities[kMaxInstances]{};
    std::atomic<u64> identities[kMaxInstances]{};  // FNV-1a of the decl name
    // Generation at which this slot's (identity, capacity) pair FIRST
    // appeared in an unbroken run of publishes. A shard that skipped
    // intermediate generations (idle during A→B→C where B removed the
    // instance) compares birth generations, so state never survives an
    // interval in which the declaration was absent — while identical
    // redeclarations keep their birth and therefore their state.
    std::atomic<u32> birth_generations[kMaxInstances]{};
    std::atomic<u64> seed{0};  // 0 = unseeded sentinel
    // Optional publication owner token. Harness targets use this to withdraw
    // only their own descriptors; an older target must not clear a newer
    // target's publication when teardown order differs from activation order.
    std::atomic<uintptr_t> owner{0};
    // Seqlocks require a single writer. Publication and owner-conditional
    // withdrawal share this lock so the owner check cannot race a replacement.
    std::atomic_flag writer_lock = ATOMIC_FLAG_INIT;
};

inline CacheRegistry& cache_registry() {
    static CacheRegistry reg;
    return reg;
}

// FNV-1a of the declaration name — the instance's identity across reloads.
// Never returns 0 (0 marks an empty thread-local identity slot).
[[nodiscard]] inline u64 cache_instance_identity(const char* name, i64 name_len) {
    ModularBits<u64> h{0xCBF29CE484222325ull};
    for (::safecpp::range_int<0> i; i < name_len; ++i) {
        h ^= ModularBits<u64>{byte_value(name[i.index()])};
        h *= ModularBits<u64>{0x100000001B3ull};
    }
    return h.bits() == 0 ? 1 : h.bits();
}

// Test hook — must run before any shard touches its tables.
inline void cache_registry_set_seed(u64 seed) {
    cache_registry().seed.store(seed, std::memory_order_relaxed);
}

inline void cache_registry_lock_writer(CacheRegistry& reg) {
    while (reg.writer_lock.test_and_set(std::memory_order_acquire)) {
    }
}

inline void cache_registry_unlock_writer(CacheRegistry& reg) {
    reg.writer_lock.clear(std::memory_order_release);
}

inline void cache_registry_publish_locked(CacheRegistry& reg,
                                          const i64* capacities,
                                          const u64* identities,
                                          i64 count,
                                          const void* owner,
                                          const u64* preserved_births = nullptr) {
    if (count < 0 || (count != 0 && (!capacities || !identities))) return;
    if (count > range_constant<CacheRegistry::kMaxInstances>().value())
        count = range_constant<CacheRegistry::kMaxInstances>().value();
    if (reg.seed.load(std::memory_order_relaxed) == 0) {
        // getrandom can be interrupted (EINTR) — retry; it only blocks
        // pre-entropy-pool-init on ancient boots. If it still fails, mix
        // ASLR'd addresses with the clock rather than publishing a public
        // constant (a fixed seed would let colliding key sets be
        // precomputed against Cache-backed rate limits).
        u64 s = 0;
        for (::safecpp::range_int<0, 17> tries; tries < 16 && s == 0; ++tries) {
#ifdef __APPLE__
            arc4random_buf(&s, sizeof(s));
#else
            constexpr auto kSeedSize = range_int<sizeof(s), sizeof(s) + 1>{};
            if (::getrandom(&s, sizeof(s), 0) != kSeedSize.to<i64>()) s = 0;
#endif
        }
        if (s == 0) {
            struct timespec ts{};
            range_int<0, 1'000'000'000> nanoseconds;
            u64 clock_seed = 0;
            if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0 && nanoseconds.try_set(ts.tv_nsec))
                clock_seed = (ModularBits<u64>{nanoseconds.to_u64()} *
                              ModularBits<u64>{0x9E3779B97F4A7C15ull})
                                 .bits();
            const u64 a = reinterpret_cast<u64>(&reg);
            const u64 b = reinterpret_cast<u64>(&reg.seed);
            const auto folded = bounded_remainder<(u64{1} << 32u)>(a ^ shift_right_bits<32>(a));
            s = CacheTable::mix(folded.to_u64(), b ^ clock_seed);
        }
        reg.seed.store(s, std::memory_order_relaxed);
    }
    // Enter the odd (in-progress) state BEFORE touching descriptors, so a
    // reader that raced past the previous even generation sees odd (or a
    // different even) on its validation re-read and retries.
    // acq_rel on the RMW matters on weakly ordered CPUs: the acquire half
    // keeps every following descriptor store after publication of the odd
    // state. A release-only store would order earlier writes, not these
    // later ones, and could expose a mixed snapshot under reordering.
    const u32 prev_gen = reg.generation.fetch_add(1, std::memory_order_acq_rel);  // odd
    const i64 old_count = reg.count.load(std::memory_order_relaxed);
    for (::safecpp::range_int<0> i; i < count; ++i) {
        // Same (identity, capacity) as the currently-published slot keeps
        // its birth generation (state persistence); anything else is born
        // at this publish.
        const bool same =
            i.value() < old_count &&
            reg.identities[i.index()].load(std::memory_order_relaxed) == identities[i.index()] &&
            reg.capacities[i.index()].load(std::memory_order_relaxed) == capacities[i.index()];
        if (preserved_births != nullptr) {
            range_int<0, __int128_t{UINT32_MAX} + 1> preserved_gen{};
            if (preserved_gen.try_set(preserved_births[i.index()])) {
                reg.birth_generations[i.index()].store(
                    preserved_gen.to<decltype(reg.birth_generations[0].load())>(),
                    std::memory_order_relaxed);
            }
        } else if (!same) {
            reg.birth_generations[i.index()].store(
                wrap_seq<GenerationSeqTag>(prev_gen).next(2).raw(), std::memory_order_relaxed);
        }
        reg.capacities[i.index()].store(capacities[i.index()], std::memory_order_relaxed);
        reg.identities[i.index()].store(identities[i.index()], std::memory_order_relaxed);
    }
    reg.count.store(count, std::memory_order_relaxed);
    reg.owner.store(reinterpret_cast<uintptr_t>(owner), std::memory_order_relaxed);
    // Leave the odd state: even generation = descriptors consistent.
    reg.generation.store(wrap_seq<GenerationSeqTag>(prev_gen).next(2).raw(),
                         std::memory_order_release);
}

inline void cache_registry_publish(const i64* capacities,
                                   const u64* identities,
                                   i64 count,
                                   const void* owner = nullptr,
                                   const u64* preserved_births = nullptr) {
    auto& reg = cache_registry();
    cache_registry_lock_writer(reg);
    cache_registry_publish_locked(reg, capacities, identities, count, owner, preserved_births);
    cache_registry_unlock_writer(reg);
}

inline bool cache_registry_unpublish_if_owner(const void* owner) {
    if (owner == nullptr) return false;
    auto& reg = cache_registry();
    cache_registry_lock_writer(reg);
    if (reg.owner.load(std::memory_order_relaxed) != reinterpret_cast<uintptr_t>(owner)) {
        cache_registry_unlock_writer(reg);
        return false;
    }
    cache_registry_publish_locked(reg, nullptr, nullptr, 0, nullptr);
    cache_registry_unlock_writer(reg);
    return true;
}

}  // namespace rut
