#pragma once

#include "rut/common/range_int.h"
#include "rut/common/types.h"
#include <atomic>

#include <string.h>
#include <sys/mman.h>
#ifdef __APPLE__
#include <stdlib.h>
#else
#include <sys/random.h>
#endif
#include <time.h>

// Hash<K, i64> substrate — per-shard strict non-evicting fixed-capacity table
// (docs/state-types.md D2, eBPF BPF_MAP_TYPE_HASH model).
//
// Unlike Cache<K, i64>, Hash<K, i64> NEVER evicts live entries:
//   - set() updates existing keys in place (returns true), inserts new keys
//     only when count < capacity (returns true), and fails visibly (returns
//     false) when full or when a string key exceeds max_key_bytes.
//   - Keys are stored verbatim in fixed-stride slots (inline bytes for Str)
//     and compared byte-for-byte after hash match, eliminating hash-collision
//     aliasing.
//   - Slot array is sized to next_pow2(capacity * 2) (load factor <= 50%), so
//     any insertion with count < capacity is guaranteed to find an empty slot.
//   - Deletion uses backward-shift deletion (zero tombstones), so probe chains
//     never degrade across long-running workloads and no rehash ever occurs.
//   - Hashing is keyed with a per-process getrandom seed (splitmix64 for
//     integer/IP keys, SipHash-2-4 for string keys) to defend against hash
//     flooding.
namespace rut {

enum class HashKeyKind : u8 {
    IP = 0,
    I64 = 1,
    Str = 2,
};

[[nodiscard]] constexpr u8 hash_key_kind_to_u8(HashKeyKind kind) {
    switch (kind) {
        case HashKeyKind::IP:
            return 0u;
        case HashKeyKind::I64:
            return 1u;
        case HashKeyKind::Str:
            return 2u;
    }
    return 0u;
}

[[nodiscard]] constexpr HashKeyKind hash_key_kind_from_u8(u8 raw) {
    if (raw == 1u) return HashKeyKind::I64;
    if (raw == 2u) return HashKeyKind::Str;
    return HashKeyKind::IP;
}

struct HashTable {
    static constexpr i64 kMinSlots = 4;
    // Maximum declared capacity (entries). Slot count is next_pow2(capacity * 2),
    // which fits comfortably within 4M slots.
    static constexpr i64 kMaxCapacity = 0x200000LL;  // 2,097,152 entries
    static constexpr i64 kMaxSlots = 0x400000LL;     // 4,194,304 slots
    static constexpr i64 kDefaultMaxKeyBytes = 256;
    static constexpr i64 kMinMaxKeyBytes = 1;
    static constexpr i64 kMaxKeyBytesLimit = 4096;
    static constexpr i64 kMaxMappedBytes = 256LL * 1024 * 1024;  // 256 MiB per instance/shard

    struct IntSlot {
        u64 hash;
        i64 key;
        i64 value;
    };
    static_assert(sizeof(IntSlot) == 24);
    static_assert(alignof(IntSlot) == 8);

    struct StrSlotHeader {
        u64 hash;
        i64 value;
        i64 key_len;
    };
    static_assert(sizeof(StrSlotHeader) == 24);
    static_assert(alignof(StrSlotHeader) == 8);

    static constexpr i64 kMinStride = 24;
    static constexpr i64 kMaxStride = 24 + kMaxKeyBytesLimit;

    using CapacityCount = range_int<0, kMaxCapacity + 1>;
    using SlotCount = range_int<0, kMaxSlots + 1>;
    using KeyBytesLimit = range_int<0, kMaxKeyBytesLimit + 1>;
    using StrideBytes = range_int<0, kMaxStride + 1>;
    using MappedBytes = range_int<0, kMaxMappedBytes + 1>;

    u64* storage = nullptr;  // mmap'd; zero-initialized (hash == 0 => empty)
    CapacityCount capacity;
    CapacityCount live_count;
    SlotCount slot_count;  // power of two >= 4, or 0 when uninitialized
    KeyBytesLimit max_key_bytes;
    StrideBytes slot_stride;
    MappedBytes mapped_bytes;
    u64 seed = 0;
    u64 sip_k1 = 0;
    HashKeyKind key_kind = HashKeyKind::IP;

    [[nodiscard]] static constexpr SlotCount compute_slot_count(i64 requested_capacity) {
        if (requested_capacity <= 0 || requested_capacity > kMaxCapacity) return {};
        CapacityCount cap;
        if (!cap.try_set(requested_capacity)) return {};
        const auto doubled = cap.scaled_by<2>();
        const auto floor_minus_one = doubled.max(range_constant<kMinSlots>()) - range_constant<1>();
        u64 bits = floor_minus_one.to_u64();
        bits |= shift_right_bits<1>(bits);
        bits |= shift_right_bits<2>(bits);
        bits |= shift_right_bits<4>(bits);
        bits |= shift_right_bits<8>(bits);
        bits |= shift_right_bits<16>(bits);
        const auto rounded = bounded_remainder<kMaxSlots>(bits) + range_constant<1>();
        SlotCount out;
        if (!out.try_set(rounded.value())) return {};
        return out;
    }

    [[nodiscard]] static constexpr StrideBytes compute_stride(HashKeyKind kind,
                                                              i64 requested_max_key_bytes) {
        if (kind != HashKeyKind::Str) {
            StrideBytes s;
            if (!s.try_set(range_constant<kMinStride>().value())) return {};
            return s;
        }
        if (requested_max_key_bytes < kMinMaxKeyBytes ||
            requested_max_key_bytes > kMaxKeyBytesLimit)
            return {};
        KeyBytesLimit kb;
        if (!kb.try_set(requested_max_key_bytes)) return {};
        // Round key storage up to 8-byte alignment so every StrSlotHeader is 8-byte aligned.
        const auto aligned_kb = (kb + range_constant<7>()).divided_by<8>().scaled_by<8>();
        StrideBytes stride;
        if (!stride.try_set((range_constant<24>() + aligned_kb).value())) return {};
        return stride;
    }

    [[nodiscard]] static constexpr MappedBytes compute_mapped_bytes(HashKeyKind kind,
                                                                    i64 requested_capacity,
                                                                    i64 requested_max_key_bytes) {
        const auto slots = compute_slot_count(requested_capacity);
        const auto stride = compute_stride(kind, requested_max_key_bytes);
        if (slots == 0 || stride == 0) return {};
        const auto total = slots * stride;
        if (total <= 0 || total > kMaxMappedBytes) return {};
        MappedBytes out;
        if (!out.try_set(total.value())) return {};
        return out;
    }

    [[nodiscard]] bool init(HashKeyKind kind,
                            i64 requested_capacity,
                            i64 requested_max_key_bytes,
                            u64 mix_seed) {
        destroy();
        if (requested_capacity <= 0 || requested_capacity > kMaxCapacity) return false;
        const i64 effective_max_key_bytes = kind == HashKeyKind::Str ? requested_max_key_bytes : 0;
        const auto slots = compute_slot_count(requested_capacity);
        const auto stride = compute_stride(kind, effective_max_key_bytes);
        const auto bytes = compute_mapped_bytes(kind, requested_capacity, effective_max_key_bytes);
        if (slots == 0 || stride == 0 || bytes == 0) return false;
        CapacityCount checked_cap;
        KeyBytesLimit checked_kb;
        size_t native_size = 0;
        if (!checked_cap.try_set(requested_capacity) ||
            !checked_kb.try_set(effective_max_key_bytes) || !bytes.try_to_unsigned(&native_size))
            return false;
        void* mem = ::mmap(
            nullptr, native_size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (mem == MAP_FAILED) return false;
        storage = reinterpret_cast<u64*>(mem);
        capacity = checked_cap;
        live_count = {};
        slot_count = slots;
        max_key_bytes = checked_kb;
        slot_stride = stride;
        mapped_bytes = bytes;
        key_kind = kind;
        seed = mix_seed;
        sip_k1 = mix_u64(mix_seed, 0x517CC1B727220A95ull);
        return true;
    }

    void destroy() {
        if (storage != nullptr) {
            size_t native_size = 0;
            if (mapped_bytes.try_to_unsigned(&native_size)) ::munmap(storage, native_size);
        }
        storage = nullptr;
        capacity = {};
        live_count = {};
        slot_count = {};
        max_key_bytes = {};
        slot_stride = {};
        mapped_bytes = {};
        seed = 0;
        sip_k1 = 0;
    }

    [[nodiscard]] i64 count() const { return live_count.value(); }

    // Seeded splitmix64 finalizer (forced non-zero so 0 stays the empty sentinel).
    [[nodiscard]] static u64 mix_u64(u64 key, u64 mix_seed) {
        ModularBits<u64> h =
            ModularBits<u64>{key ^ mix_seed} * ModularBits<u64>{0x9E3779B97F4A7C15ull};
        h ^= h.shift_right<29>();
        h *= ModularBits<u64>{0xBF58476D1CE4E5B9ull};
        h ^= h.shift_right<32>();
        return h.bits() == 0 ? 1 : h.bits();
    }

    template <unsigned B>
    [[nodiscard]] static constexpr ModularBits<u64> rotl64(ModularBits<u64> x) {
        static_assert(B > 0u && B < 64u);
        return x.shift_left<B>() | x.shift_right<64u - B>();
    }

    static void sip_round(ModularBits<u64>& v0,
                          ModularBits<u64>& v1,
                          ModularBits<u64>& v2,
                          ModularBits<u64>& v3) {
        v0 += v1;
        v1 = rotl64<13>(v1);
        v1 ^= v0;
        v0 = rotl64<32>(v0);
        v2 += v3;
        v3 = rotl64<16>(v3);
        v3 ^= v2;
        v0 += v3;
        v3 = rotl64<21>(v3);
        v3 ^= v0;
        v2 += v1;
        v1 = rotl64<17>(v1);
        v1 ^= v2;
        v2 = rotl64<32>(v2);
    }

    // Keyed SipHash-2-4 for string keys (forced non-zero).
    [[nodiscard]] u64 hash_str(const char* ptr, KeyBytesLimit len) const {
        ModularBits<u64> v0{0x736f6d6570736575ull ^ seed};
        ModularBits<u64> v1{0x646f72616e646f6dull ^ sip_k1};
        ModularBits<u64> v2{0x6c7967656e657261ull ^ seed};
        ModularBits<u64> v3{0x7465646279746573ull ^ sip_k1};

        const auto full_blocks = len.divided_by<8>();
        for (KeyBytesLimit block_idx; block_idx < full_blocks.value(); ++block_idx) {
            const auto base = block_idx.scaled_by<8>();
            u64 m = 0;
            ::memcpy(&m, ptr + base.index(), sizeof(m));
            const ModularBits<u64> word{m};
            v3 ^= word;
            sip_round(v0, v1, v2, v3);
            sip_round(v0, v1, v2, v3);
            v0 ^= word;
        }

        ModularBits<u64> tail = ModularBits<u64>{len.to_u64() & 0xffull}.shift_left<56>();
        const auto rem_start = full_blocks.scaled_by<8>();
        const auto rem = len - rem_start;
        for (range_int<0, 8> r; r < rem.value(); ++r) {
            const u64 b = range_int{byte_value(ptr[(rem_start + r).index()])}.to_u64();
            tail |= ModularBits<u64>{b}.shift_left(r.scaled_by<8>());
        }
        v3 ^= tail;
        sip_round(v0, v1, v2, v3);
        sip_round(v0, v1, v2, v3);
        v0 ^= tail;

        v2 ^= ModularBits<u64>{0xffull};
        sip_round(v0, v1, v2, v3);
        sip_round(v0, v1, v2, v3);
        sip_round(v0, v1, v2, v3);
        sip_round(v0, v1, v2, v3);
        const u64 out = (v0 ^ v1 ^ v2 ^ v3).bits();
        return out == 0 ? 1 : out;
    }

    [[nodiscard]] u64 hash_int(i64 key) const {
        u64 bits = 0;
        ::memcpy(&bits, &key, sizeof(bits));
        return mix_u64(bits, seed);
    }

    [[nodiscard]] u64 slot_mask() const {
        const auto mask = (slot_count - range_constant<1>()) + range_constant<kMaxSlots>();
        return bounded_remainder<kMaxSlots>(mask.to_u64()).to_u64();
    }

    [[nodiscard]] SlotCount slot_index_from_hash(u64 h) const {
        SlotCount idx;
        if (!idx.try_set(bounded_remainder<kMaxSlots>(h & slot_mask()).value())) return {};
        return idx;
    }

    [[nodiscard]] SlotCount next_slot(SlotCount idx) const {
        const auto next = idx + range_constant<1>();
        if (next < slot_count.value()) {
            SlotCount out;
            if (!out.try_set(next.value())) return {};
            return out;
        }
        return {};
    }

    [[nodiscard]] u64* slot_words(SlotCount idx) const {
        const auto off = idx * slot_stride;
        MappedBytes byte_off;
        if (!byte_off.try_set(off.value())) return storage;
        return storage + byte_off.divided_by<8>().index();
    }

    [[nodiscard]] IntSlot* int_slot(SlotCount idx) const {
        return reinterpret_cast<IntSlot*>(slot_words(idx));
    }

    [[nodiscard]] StrSlotHeader* str_header(SlotCount idx) const {
        return reinterpret_cast<StrSlotHeader*>(slot_words(idx));
    }

    [[nodiscard]] char* str_key_buf(SlotCount idx) const {
        static_assert(sizeof(StrSlotHeader) % sizeof(u64) == 0);
        return reinterpret_cast<char*>(slot_words(idx) + (sizeof(StrSlotHeader) / sizeof(u64)));
    }

    [[nodiscard]] u64 slot_hash_at(SlotCount idx) const {
        if (key_kind != HashKeyKind::Str) return int_slot(idx)->hash;
        return str_header(idx)->hash;
    }

    void copy_slot(SlotCount dst, SlotCount src) {
        size_t stride_sz = 0;
        if (slot_stride.try_to_unsigned(&stride_sz))
            ::memcpy(slot_words(dst), slot_words(src), stride_sz);
    }

    void clear_slot(SlotCount idx) {
        size_t stride_sz = 0;
        if (slot_stride.try_to_unsigned(&stride_sz)) ::memset(slot_words(idx), 0, stride_sz);
    }

    // Backward-shift deletion restoring linear-probing cluster invariants with zero tombstones.
    void erase_at(SlotCount found_idx) {
        const u64 mask = slot_mask();
        SlotCount hole = found_idx;
        SlotCount cur = next_slot(hole);
        for (SlotCount step; step < slot_count.value(); ++step) {
            const u64 cur_hash = slot_hash_at(cur);
            if (cur_hash == 0) break;
            const ModularBits<u64> home{cur_hash & mask};
            const u64 dist_hole = (ModularBits<u64>{hole.to_u64()} - home).bits() & mask;
            const u64 dist_cur = (ModularBits<u64>{cur.to_u64()} - home).bits() & mask;
            if (dist_hole < dist_cur) {
                copy_slot(hole, cur);
                hole = cur;
            }
            cur = next_slot(cur);
        }
        clear_slot(hole);
        if (live_count > 0) --live_count;
    }

    [[nodiscard]] bool get_int(i64 key, i64* out) const {
        if (storage == nullptr || key_kind == HashKeyKind::Str || out == nullptr) return false;
        const u64 h = hash_int(key);
        SlotCount idx = slot_index_from_hash(h);
        for (SlotCount step; step < slot_count.value(); ++step) {
            const IntSlot* s = int_slot(idx);
            if (s->hash == 0) return false;
            if (s->hash == h && s->key == key) {
                *out = s->value;
                return true;
            }
            idx = next_slot(idx);
        }
        return false;
    }

    [[nodiscard]] bool set_int(i64 key, i64 value) {
        if (storage == nullptr || key_kind == HashKeyKind::Str) return false;
        const u64 h = hash_int(key);
        SlotCount idx = slot_index_from_hash(h);
        for (SlotCount step; step < slot_count.value(); ++step) {
            IntSlot* s = int_slot(idx);
            if (s->hash == 0) {
                if (live_count >= capacity.value()) return false;
                s->hash = h;
                s->key = key;
                s->value = value;
                ++live_count;
                return true;
            }
            if (s->hash == h && s->key == key) {
                s->value = value;
                return true;
            }
            idx = next_slot(idx);
        }
        return false;
    }

    [[nodiscard]] bool del_int(i64 key) {
        if (storage == nullptr || key_kind == HashKeyKind::Str) return false;
        const u64 h = hash_int(key);
        SlotCount idx = slot_index_from_hash(h);
        for (SlotCount step; step < slot_count.value(); ++step) {
            const IntSlot* s = int_slot(idx);
            if (s->hash == 0) return false;
            if (s->hash == h && s->key == key) {
                erase_at(idx);
                return true;
            }
            idx = next_slot(idx);
        }
        return false;
    }

    [[nodiscard]] bool get_str(const char* ptr, i64 len, i64* out) const {
        if (storage == nullptr || key_kind != HashKeyKind::Str || out == nullptr) return false;
        if (len < 0 || len > max_key_bytes.value() || (len > 0 && ptr == nullptr)) return false;
        KeyBytesLimit klen;
        if (!klen.try_set(len)) return false;
        size_t cmp_len = 0;
        if (!klen.try_to_unsigned(&cmp_len)) return false;
        const u64 h = hash_str(ptr, klen);
        SlotCount idx = slot_index_from_hash(h);
        for (SlotCount step; step < slot_count.value(); ++step) {
            const StrSlotHeader* hdr = str_header(idx);
            if (hdr->hash == 0) return false;
            if (hdr->hash == h && hdr->key_len == len &&
                (cmp_len == 0 || ::memcmp(str_key_buf(idx), ptr, cmp_len) == 0)) {
                *out = hdr->value;
                return true;
            }
            idx = next_slot(idx);
        }
        return false;
    }

    [[nodiscard]] bool set_str(const char* ptr, i64 len, i64 value) {
        if (storage == nullptr || key_kind != HashKeyKind::Str) return false;
        if (len < 0 || len > max_key_bytes.value() || (len > 0 && ptr == nullptr)) return false;
        KeyBytesLimit klen;
        if (!klen.try_set(len)) return false;
        size_t copy_len = 0;
        if (!klen.try_to_unsigned(&copy_len)) return false;
        const u64 h = hash_str(ptr, klen);
        SlotCount idx = slot_index_from_hash(h);
        for (SlotCount step; step < slot_count.value(); ++step) {
            StrSlotHeader* hdr = str_header(idx);
            if (hdr->hash == 0) {
                if (live_count >= capacity.value()) return false;
                hdr->hash = h;
                hdr->value = value;
                hdr->key_len = len;
                if (copy_len > 0) ::memcpy(str_key_buf(idx), ptr, copy_len);
                ++live_count;
                return true;
            }
            if (hdr->hash == h && hdr->key_len == len &&
                (copy_len == 0 || ::memcmp(str_key_buf(idx), ptr, copy_len) == 0)) {
                hdr->value = value;
                return true;
            }
            idx = next_slot(idx);
        }
        return false;
    }

    [[nodiscard]] bool del_str(const char* ptr, i64 len) {
        if (storage == nullptr || key_kind != HashKeyKind::Str) return false;
        if (len < 0 || len > max_key_bytes.value() || (len > 0 && ptr == nullptr)) return false;
        KeyBytesLimit klen;
        if (!klen.try_set(len)) return false;
        size_t cmp_len = 0;
        if (!klen.try_to_unsigned(&cmp_len)) return false;
        const u64 h = hash_str(ptr, klen);
        SlotCount idx = slot_index_from_hash(h);
        for (SlotCount step; step < slot_count.value(); ++step) {
            const StrSlotHeader* hdr = str_header(idx);
            if (hdr->hash == 0) return false;
            if (hdr->hash == h && hdr->key_len == len &&
                (cmp_len == 0 || ::memcmp(str_key_buf(idx), ptr, cmp_len) == 0)) {
                erase_at(idx);
                return true;
            }
            idx = next_slot(idx);
        }
        return false;
    }
};

// Process-global descriptors for declared Hash<K, i64> instances.
// Mirrors CacheRegistry's seqlock + birth_generation persistence protocol so
// identical declarations retain their per-shard state across config reloads.
struct HashRegistry {
    static constexpr i64 kMaxInstances = 8;
    std::atomic<u64> generation{0};  // 0 = never published; odd = publishing
    std::atomic<i64> count{0};
    std::atomic<i64> capacities[kMaxInstances]{};
    std::atomic<u64> identities[kMaxInstances]{};
    std::atomic<u8> key_kinds[kMaxInstances]{};
    std::atomic<i64> max_key_bytes[kMaxInstances]{};
    std::atomic<u64> birth_generations[kMaxInstances]{};
    std::atomic<u64> seed{0};
    std::atomic<uintptr_t> owner{0};
    std::atomic_flag writer_lock = ATOMIC_FLAG_INIT;
};

[[nodiscard]] inline HashRegistry& hash_registry() {
    static HashRegistry reg;
    return reg;
}

[[nodiscard]] inline u64 hash_instance_identity(const char* name,
                                                i64 name_len,
                                                HashKeyKind key_kind) {
    ModularBits<u64> h{0xCBF29CE484222325ull};
    h ^= ModularBits<u64>{hash_key_kind_to_u8(key_kind)};
    h *= ModularBits<u64>{0x100000001B3ull};
    // Domain separator prevents mixing key_kind into a name prefix.
    h ^= ModularBits<u64>{0xFFu};
    h *= ModularBits<u64>{0x100000001B3ull};
    range_int<0, kI64ExclusiveEnd> bounded_len;
    if (!bounded_len.try_set(name_len)) return h.bits() == 0 ? 1 : h.bits();
    for (range_int<0, kI64ExclusiveEnd> i; i < bounded_len.value(); ++i) {
        h ^= ModularBits<u64>{byte_value(name[i.index()])};
        h *= ModularBits<u64>{0x100000001B3ull};
    }
    return h.bits() == 0 ? 1 : h.bits();
}

inline void hash_registry_set_seed(u64 seed) {
    hash_registry().seed.store(seed, std::memory_order_relaxed);
}

inline void hash_registry_lock_writer(HashRegistry& reg) {
    while (reg.writer_lock.test_and_set(std::memory_order_acquire)) {
    }
}

inline void hash_registry_unlock_writer(HashRegistry& reg) {
    reg.writer_lock.clear(std::memory_order_release);
}

inline void hash_registry_publish_locked(HashRegistry& reg,
                                         const i64* capacities,
                                         const u64* identities,
                                         const HashKeyKind* key_kinds,
                                         const i64* max_key_bytes,
                                         i64 count,
                                         const void* owner,
                                         const u64* preserved_births = nullptr) {
    using InstanceCount = range_int<0, HashRegistry::kMaxInstances + 1>;
    using InstanceSlot = range_int<0, HashRegistry::kMaxInstances>;
    if (count < 0 || (count != 0 && (!capacities || !identities || !key_kinds || !max_key_bytes)))
        return;
    InstanceCount bounded_count;
    if (!bounded_count.try_set(count))
        bounded_count = range_constant<HashRegistry::kMaxInstances>();
    if (reg.seed.load(std::memory_order_relaxed) == 0) {
        u64 s = 0;
        for (range_int<0, 17> tries; tries < 16 && s == 0; ++tries) {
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
            s = HashTable::mix_u64(folded.to_u64(), b ^ clock_seed);
        }
        reg.seed.store(s, std::memory_order_relaxed);
    }
    const u64 prev_gen = reg.generation.fetch_add(1, std::memory_order_acq_rel);  // odd
    const u64 next_gen = (ModularBits<u64>{prev_gen} + ModularBits<u64>{2}).bits();
    const i64 old_count = reg.count.load(std::memory_order_relaxed);
    for (InstanceCount i; i < bounded_count.value(); ++i) {
        InstanceSlot slot;
        if (!slot.try_set(i.value())) break;
        const u8 kind_raw = hash_key_kind_to_u8(key_kinds[slot.index()]);
        const bool same =
            i.value() < old_count &&
            slot.at(reg.identities).load(std::memory_order_relaxed) == identities[slot.index()] &&
            slot.at(reg.capacities).load(std::memory_order_relaxed) == capacities[slot.index()] &&
            slot.at(reg.key_kinds).load(std::memory_order_relaxed) == kind_raw &&
            slot.at(reg.max_key_bytes).load(std::memory_order_relaxed) ==
                max_key_bytes[slot.index()];
        if (preserved_births != nullptr) {
            slot.at(reg.birth_generations)
                .store(preserved_births[slot.index()], std::memory_order_relaxed);
        } else if (!same) {
            slot.at(reg.birth_generations).store(next_gen, std::memory_order_relaxed);
        }
        slot.at(reg.capacities).store(capacities[slot.index()], std::memory_order_relaxed);
        slot.at(reg.identities).store(identities[slot.index()], std::memory_order_relaxed);
        slot.at(reg.key_kinds).store(kind_raw, std::memory_order_relaxed);
        slot.at(reg.max_key_bytes).store(max_key_bytes[slot.index()], std::memory_order_relaxed);
    }
    reg.count.store(bounded_count.value(), std::memory_order_relaxed);
    reg.owner.store(reinterpret_cast<uintptr_t>(owner), std::memory_order_relaxed);
    reg.generation.store(next_gen, std::memory_order_release);
}

inline void hash_registry_publish(const i64* capacities,
                                  const u64* identities,
                                  const HashKeyKind* key_kinds,
                                  const i64* max_key_bytes,
                                  i64 count,
                                  const void* owner = nullptr,
                                  const u64* preserved_births = nullptr) {
    auto& reg = hash_registry();
    hash_registry_lock_writer(reg);
    hash_registry_publish_locked(
        reg, capacities, identities, key_kinds, max_key_bytes, count, owner, preserved_births);
    hash_registry_unlock_writer(reg);
}

[[nodiscard]] inline bool hash_registry_unpublish_if_owner(const void* owner) {
    if (owner == nullptr) return false;
    auto& reg = hash_registry();
    hash_registry_lock_writer(reg);
    if (reg.owner.load(std::memory_order_relaxed) != reinterpret_cast<uintptr_t>(owner)) {
        hash_registry_unlock_writer(reg);
        return false;
    }
    hash_registry_publish_locked(reg, nullptr, nullptr, nullptr, nullptr, 0, nullptr);
    hash_registry_unlock_writer(reg);
    return true;
}

}  // namespace rut
