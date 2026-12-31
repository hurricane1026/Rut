#pragma once

#include "rut/common/range_int.h"
#include "rut/common/types.h"
#include <atomic>

#include <sys/mman.h>

// Set<IP> / Set<CIDR> substrate — per-shard exact IPv4 LPM radix trie
// (eBPF BPF_MAP_TYPE_LPM_TRIE model).
//
// Preallocated single-mmap Patricia/radix node pool with intrusive freelist:
//   - Every non-root, non-terminal node always has 2 children (enforced by
//     node-splicing on remove()), so total live nodes <= 2 * live_count + 1.
//   - Allocating 2 * capacity + 4 nodes guarantees add() never exhausts the
//     node pool while live_count < capacity.
//   - contains(ip) walks at most 33 nodes (O(1) bounded depth), matching any
//     covering CIDR prefix for Set<CIDR> (or exact /32 for Set<IP>).
//   - Zero hot-path heap allocation, zero eviction, fail-closed on full set
//     or malformed CIDR string.
namespace rut {

enum class CidrSetKind : u8 {
    IP = 0,
    Cidr = 1,
};

[[nodiscard]] constexpr u8 cidr_set_kind_to_u8(CidrSetKind kind) {
    return kind == CidrSetKind::Cidr ? 1u : 0u;
}

[[nodiscard]] constexpr CidrSetKind cidr_set_kind_from_u8(u8 raw) {
    return raw == 1u ? CidrSetKind::Cidr : CidrSetKind::IP;
}

struct CidrSetTable {
    static constexpr i64 kMaxCapacity = 262144;  // 256K entries
    static constexpr i64 kMaxNodes = kMaxCapacity * 2 + 4;
    static constexpr i64 kNodeBytes = 40;
    static constexpr i64 kMaxMappedBytes = kMaxNodes * kNodeBytes;

    struct Node {
        i64 child[2];  // 0 = null; 1..node_capacity = 1-based index (child[0] = next free)
        u64 prefix;    // host-order IPv4 in low 32 bits, masked to prefix_len MSBs
        i64 prefix_len;
        u8 is_terminal;
        u8 pad[7];
    };
    static_assert(range_constant<sizeof(Node)>().value() == kNodeBytes);

    using CapacityCount = range_int<0, kMaxCapacity + 1>;
    using NodeCount = range_int<0, kMaxNodes + 1>;
    using MappedBytes = range_int<0, kMaxMappedBytes + 1>;
    using PrefixLen = range_int<0, 33>;

    Node* nodes = nullptr;
    CapacityCount capacity;
    CapacityCount live_count;
    NodeCount node_capacity;  // total slots (index 0 unused sentinel, 1 = root)
    NodeCount next_fresh;     // next never-used node index
    i64 free_head = 0;        // 1-based freelist head (0 = empty)
    MappedBytes mapped_bytes;
    CidrSetKind kind = CidrSetKind::Cidr;

    [[nodiscard]] static constexpr u64 prefix_mask(i64 len) {
        if (len >= 32) return 0xffffffffull;
        range_int<1, 32> length;
        if (!length.try_set(len)) return 0ull;
        const auto shift_r = range_constant<32>() - length;
        return (ModularBits<u64>{0xffffffffull}.shift_left(shift_r).bits()) & 0xffffffffull;
    }

    [[nodiscard]] static constexpr i64 bit_at(u64 ip, i64 pos) {
        range_int<0, 32> position;
        if (!position.try_set(pos)) return 0;
        const auto shift_r = range_constant<31>() - position;
        return ((bounded_shift_right(ip, shift_r)) & 1ull) != 0 ? 1 : 0;
    }

    [[nodiscard]] static constexpr i64 common_prefix_len(u64 a, u64 b, i64 max_len) {
        const u64 diff = (a ^ b) & 0xffffffffull;
        i64 matched = 0;
        for (range_int<0, 33> i; i < max_len && i < 32; ++i) {
            if (bit_at(diff, i.value()) != 0) break;
            matched = (i + range_constant<1>()).value();
        }
        return matched;
    }

    // Strict IPv4 CIDR parser: "a.b.c.d/p" or bare "a.b.c.d" (treated as /32).
    [[nodiscard]] static bool parse_ipv4_cidr(const char* ptr,
                                              i64 len,
                                              u64* out_prefix,
                                              i64* out_prefix_len) {
        if (ptr == nullptr || len < 7 || len > 18 || out_prefix == nullptr ||
            out_prefix_len == nullptr)
            return false;
        range_int<0, 19> slen;
        if (!slen.try_set(len)) return false;

        ModularBits<u64> ip{0};
        range_int<0, 19> pos;
        for (range_int<0, 5> oct; oct < 4; ++oct) {
            if (pos >= slen.value()) return false;
            range_int<0, 256> val;
            range_int<0, 4> digits;
            while (pos < slen.value()) {
                const char ch = ptr[pos.index()];
                if (ch < '0' || ch > '9') break;
                if (digits > 0 && val == 0) return false;  // reject leading zero
                range_int<0, 10> digit;
                if (!digit.try_set((range_int{byte_value(ch)} - range_constant<'0'>()).value()))
                    return false;
                if (!val.try_set((val.scaled_by<10>() + digit).value())) return false;
                if (!digits.try_set((digits + range_constant<1>()).value())) return false;
                ++pos;
            }
            if (digits == 0) return false;
            ip = ip.shift_left<8>() | ModularBits<u64>{val.to_u64()};
            if (oct < 3) {
                if (pos >= slen.value() || ptr[pos.index()] != '.') return false;
                ++pos;
            }
        }

        i64 plen = 32;
        if (pos < slen.value()) {
            if (ptr[pos.index()] != '/') return false;
            ++pos;
            if (pos >= slen.value()) return false;
            range_int<0, 33> pval;
            range_int<0, 3> pdigits;
            while (pos < slen.value()) {
                const char ch = ptr[pos.index()];
                if (ch < '0' || ch > '9') return false;
                if (pdigits > 0 && pval == 0) return false;
                range_int<0, 10> digit;
                if (!digit.try_set((range_int{byte_value(ch)} - range_constant<'0'>()).value()))
                    return false;
                if (!pval.try_set((pval.scaled_by<10>() + digit).value())) return false;
                if (!pdigits.try_set((pdigits + range_constant<1>()).value())) return false;
                ++pos;
            }
            if (pdigits == 0) return false;
            plen = pval.value();
        }
        *out_prefix = ip.bits() & prefix_mask(plen);
        *out_prefix_len = plen;
        return true;
    }

    [[nodiscard]] bool init(CidrSetKind set_kind, i64 requested_capacity) {
        destroy();
        if (requested_capacity <= 0 || requested_capacity > kMaxCapacity) return false;
        CapacityCount cap;
        if (!cap.try_set(requested_capacity)) return false;
        NodeCount ncap;
        if (!ncap.try_set((cap.scaled_by<2>() + range_constant<4>()).value())) return false;
        const auto bytes = ncap.scaled_by<kNodeBytes>();
        MappedBytes checked_bytes;
        size_t native_size = 0;
        if (!checked_bytes.try_set(bytes.value()) || !checked_bytes.try_to_unsigned(&native_size))
            return false;
        void* mem = ::mmap(
            nullptr, native_size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (mem == MAP_FAILED) return false;
        nodes = reinterpret_cast<Node*>(mem);
        capacity = cap;
        live_count = {};
        node_capacity = ncap;
        // Node 0 = null sentinel; Node 1 = root (0.0.0.0/0, non-terminal).
        if (!next_fresh.try_set(2)) {
            destroy();
            return false;
        }
        free_head = 0;
        mapped_bytes = checked_bytes;
        kind = set_kind;
        return true;
    }

    void destroy() {
        if (nodes != nullptr) {
            size_t native_size = 0;
            if (mapped_bytes.try_to_unsigned(&native_size)) ::munmap(nodes, native_size);
        }
        nodes = nullptr;
        capacity = {};
        live_count = {};
        node_capacity = {};
        next_fresh = {};
        free_head = 0;
        mapped_bytes = {};
    }

    [[nodiscard]] i64 count() const { return live_count.value(); }

    [[nodiscard]] Node* node_at(i64 idx) const {
        NodeCount checked;
        if (idx <= 0 || idx >= node_capacity.value() || !checked.try_set(idx)) return nullptr;
        return &nodes[checked.index()];
    }

    [[nodiscard]] i64 alloc_node(u64 prefix, i64 prefix_len, u8 terminal) {
        i64 idx = 0;
        if (free_head > 0) {
            Node* n = node_at(free_head);
            if (n == nullptr) return 0;
            idx = free_head;
            free_head = n->child[0];
        } else {
            if (next_fresh >= node_capacity.value()) return 0;
            idx = next_fresh.value();
            ++next_fresh;
        }
        Node* n = node_at(idx);
        if (n == nullptr) return 0;
        n->child[0] = 0;
        n->child[1] = 0;
        n->prefix = prefix;
        n->prefix_len = prefix_len;
        n->is_terminal = terminal;
        return idx;
    }

    void free_node(i64 idx) {
        Node* n = node_at(idx);
        if (n == nullptr) return;
        n->child[0] = free_head;
        n->child[1] = 0;
        n->prefix = 0;
        n->prefix_len = 0;
        n->is_terminal = 0;
        free_head = idx;
    }

    [[nodiscard]] bool contains_ip(u64 ip_host_order) const {
        if (nodes == nullptr) return false;
        const u64 ip = ip_host_order & 0xffffffffull;
        i64 cur_idx = 1;
        for (range_int<0, 35> step; step < 34 && cur_idx != 0; ++step) {
            const Node* cur = node_at(cur_idx);
            if (cur == nullptr) return false;
            if (cur->prefix_len > 0 && (ip & prefix_mask(cur->prefix_len)) != cur->prefix)
                return false;
            if (cur->is_terminal != 0) return true;
            if (cur->prefix_len >= 32) return false;
            const i64 dir = bit_at(ip, cur->prefix_len);
            cur_idx = cur->child[dir == 0 ? 0 : 1];
        }
        return false;
    }

    [[nodiscard]] bool add_prefix(u64 raw_prefix, i64 prefix_len) {
        if (nodes == nullptr || prefix_len < 0 || prefix_len > 32) return false;
        const u64 prefix = raw_prefix & prefix_mask(prefix_len);
        i64 cur_idx = 1;
        i64 parent_idx = 0;
        i64 parent_dir = 0;
        for (range_int<0, 35> step; step < 34; ++step) {
            Node* cur = node_at(cur_idx);
            if (cur == nullptr) return false;
            const i64 min_len = cur->prefix_len < prefix_len ? cur->prefix_len : prefix_len;
            const i64 cpl = common_prefix_len(cur->prefix, prefix, min_len);
            if (cpl < cur->prefix_len) {
                if (live_count >= capacity.value()) return false;
                Node* parent = node_at(parent_idx);
                if (parent == nullptr) return false;
                const u64 split_prefix = prefix & prefix_mask(cpl);
                const i64 cur_dir = bit_at(cur->prefix, cpl);
                if (cpl == prefix_len) {
                    const i64 split_idx = alloc_node(split_prefix, cpl, 1u);
                    if (split_idx == 0) return false;
                    Node* split = node_at(split_idx);
                    split->child[cur_dir == 0 ? 0 : 1] = cur_idx;
                    parent->child[parent_dir == 0 ? 0 : 1] = split_idx;
                    ++live_count;
                    return true;
                }
                const i64 split_idx = alloc_node(split_prefix, cpl, 0u);
                if (split_idx == 0) return false;
                const i64 leaf_idx = alloc_node(prefix, prefix_len, 1u);
                if (leaf_idx == 0) {
                    free_node(split_idx);
                    return false;
                }
                Node* split = node_at(split_idx);
                const i64 leaf_dir = bit_at(prefix, cpl);
                split->child[cur_dir == 0 ? 0 : 1] = cur_idx;
                split->child[leaf_dir == 0 ? 0 : 1] = leaf_idx;
                parent->child[parent_dir == 0 ? 0 : 1] = split_idx;
                ++live_count;
                return true;
            }
            if (prefix_len == cur->prefix_len) {
                if (cur->is_terminal != 0) return true;
                if (live_count >= capacity.value()) return false;
                cur->is_terminal = 1u;
                ++live_count;
                return true;
            }
            const i64 dir = bit_at(prefix, cur->prefix_len);
            const i64 next_idx = cur->child[dir == 0 ? 0 : 1];
            if (next_idx == 0) {
                if (live_count >= capacity.value()) return false;
                const i64 leaf_idx = alloc_node(prefix, prefix_len, 1u);
                if (leaf_idx == 0) return false;
                cur->child[dir == 0 ? 0 : 1] = leaf_idx;
                ++live_count;
                return true;
            }
            parent_idx = cur_idx;
            parent_dir = dir;
            cur_idx = next_idx;
        }
        return false;
    }

    [[nodiscard]] bool remove_prefix(u64 raw_prefix, i64 prefix_len) {
        if (nodes == nullptr || prefix_len < 0 || prefix_len > 32) return false;
        const u64 prefix = raw_prefix & prefix_mask(prefix_len);
        i64 path_nodes[34]{};
        i64 path_dirs[34]{};
        range_int<0, 35> depth;
        i64 cur_idx = 1;
        for (range_int<0, 35> step; step < 34 && cur_idx != 0; ++step) {
            Node* cur = node_at(cur_idx);
            if (cur == nullptr) return false;
            if (cur->prefix_len > prefix_len) return false;
            if (cur->prefix_len > 0 && (prefix & prefix_mask(cur->prefix_len)) != cur->prefix)
                return false;
            if (cur->prefix_len == prefix_len) {
                if (cur->is_terminal == 0) return false;
                cur->is_terminal = 0u;
                if (live_count > 0) --live_count;
                // Prune/splice non-root non-terminal nodes back to freelist.
                i64 node_idx = cur_idx;
                while (depth > 0 && node_idx != 1) {
                    Node* n = node_at(node_idx);
                    if (n == nullptr || n->is_terminal != 0) break;
                    const i64 c0 = n->child[0];
                    const i64 c1 = n->child[1];
                    if (c0 != 0 && c1 != 0) break;
                    --depth;
                    range_int<0, 34> slot;
                    if (!slot.try_set(depth.value())) break;
                    const i64 p_idx = slot.at(path_nodes);
                    const i64 p_dir = slot.at(path_dirs);
                    Node* parent = node_at(p_idx);
                    if (parent == nullptr) break;
                    const i64 replacement = c0 != 0 ? c0 : c1;
                    parent->child[p_dir == 0 ? 0 : 1] = replacement;
                    free_node(node_idx);
                    node_idx = p_idx;
                }
                return true;
            }
            const i64 dir = bit_at(prefix, cur->prefix_len);
            range_int<0, 34> slot;
            if (!slot.try_set(depth.value())) return false;
            slot.at(path_nodes) = cur_idx;
            slot.at(path_dirs) = dir;
            ++depth;
            cur_idx = cur->child[dir == 0 ? 0 : 1];
        }
        return false;
    }

    [[nodiscard]] bool add_cidr_str(const char* ptr, i64 len) {
        if (kind != CidrSetKind::Cidr) return false;
        u64 prefix = 0;
        i64 plen = 0;
        if (!parse_ipv4_cidr(ptr, len, &prefix, &plen)) return false;
        return add_prefix(prefix, plen);
    }

    [[nodiscard]] bool remove_cidr_str(const char* ptr, i64 len) {
        if (kind != CidrSetKind::Cidr) return false;
        u64 prefix = 0;
        i64 plen = 0;
        if (!parse_ipv4_cidr(ptr, len, &prefix, &plen)) return false;
        return remove_prefix(prefix, plen);
    }
};

struct CidrSetRegistry {
    static constexpr i64 kMaxInstances = 8;
    std::atomic<u64> generation{0};
    std::atomic<i64> count{0};
    std::atomic<i64> capacities[kMaxInstances]{};
    std::atomic<u64> identities[kMaxInstances]{};
    std::atomic<u8> kinds[kMaxInstances]{};
    std::atomic<u64> birth_generations[kMaxInstances]{};
    std::atomic<uintptr_t> owner{0};
    std::atomic_flag writer_lock = ATOMIC_FLAG_INIT;
};

[[nodiscard]] inline CidrSetRegistry& cidr_set_registry() {
    static CidrSetRegistry reg;
    return reg;
}

[[nodiscard]] inline u64 cidr_set_instance_identity(const char* name, i64 name_len) {
    ModularBits<u64> h{0xCBF29CE484222325ull};
    range_int<0, kI64ExclusiveEnd> len;
    if (name != nullptr && len.try_set(name_len)) {
        for (range_int<0, kI64ExclusiveEnd> i; i < len.value(); ++i) {
            h ^= ModularBits<u64>{byte_value(name[i.index()])};
            h *= ModularBits<u64>{0x100000001B3ull};
        }
    }
    return h.bits() == 0 ? 1 : h.bits();
}

inline void cidr_set_registry_lock_writer(CidrSetRegistry& reg) {
    while (reg.writer_lock.test_and_set(std::memory_order_acquire)) {
    }
}

inline void cidr_set_registry_unlock_writer(CidrSetRegistry& reg) {
    reg.writer_lock.clear(std::memory_order_release);
}

inline void cidr_set_registry_publish_locked(CidrSetRegistry& reg,
                                             const i64* capacities,
                                             const u64* identities,
                                             const CidrSetKind* kinds,
                                             i64 count,
                                             const void* owner,
                                             const u64* preserved_births = nullptr) {
    if (count < 0 || (count != 0 && (!capacities || !identities || !kinds))) return;
    if (count > CidrSetRegistry::kMaxInstances) count = CidrSetRegistry::kMaxInstances;
    range_int<0, CidrSetRegistry::kMaxInstances + 1> bounded_count;
    if (!bounded_count.try_set(count)) return;
    const u64 prev_gen = reg.generation.fetch_add(1, std::memory_order_acq_rel);
    const u64 next_gen = (ModularBits<u64>{prev_gen} + ModularBits<u64>{2}).bits();
    const i64 old_count = reg.count.load(std::memory_order_relaxed);
    i64 old_capacities[CidrSetRegistry::kMaxInstances] = {};
    u64 old_identities[CidrSetRegistry::kMaxInstances] = {};
    u8 old_kinds[CidrSetRegistry::kMaxInstances] = {};
    u64 old_births[CidrSetRegistry::kMaxInstances] = {};
    bool old_matched[CidrSetRegistry::kMaxInstances] = {};
    range_int<0, CidrSetRegistry::kMaxInstances + 1> bounded_old_count;
    if (!bounded_old_count.try_set(old_count)) {
        reg.generation.store(next_gen, std::memory_order_release);
        return;
    }
    for (range_int<0, CidrSetRegistry::kMaxInstances + 1> i; i < bounded_old_count.value(); ++i) {
        range_int<0, CidrSetRegistry::kMaxInstances> slot;
        if (!slot.try_set(i.value())) break;
        slot.at(old_capacities) = slot.at(reg.capacities).load(std::memory_order_relaxed);
        slot.at(old_identities) = slot.at(reg.identities).load(std::memory_order_relaxed);
        slot.at(old_kinds) = slot.at(reg.kinds).load(std::memory_order_relaxed);
        slot.at(old_births) = slot.at(reg.birth_generations).load(std::memory_order_relaxed);
    }
    for (range_int<0, CidrSetRegistry::kMaxInstances + 1> i; i < bounded_count.value(); ++i) {
        range_int<0, CidrSetRegistry::kMaxInstances> slot;
        if (!slot.try_set(i.value())) break;
        const u8 kind_raw = cidr_set_kind_to_u8(kinds[slot.index()]);
        u64 birth = next_gen;
        if (preserved_births != nullptr) {
            birth = preserved_births[slot.index()];
        } else {
            for (range_int<0, CidrSetRegistry::kMaxInstances + 1> old;
                 old < bounded_old_count.value();
                 ++old) {
                range_int<0, CidrSetRegistry::kMaxInstances> old_slot;
                if (!old_slot.try_set(old.value())) break;
                if (old_slot.at(old_matched) ||
                    old_slot.at(old_identities) != identities[slot.index()] ||
                    old_slot.at(old_capacities) != capacities[slot.index()] ||
                    old_slot.at(old_kinds) != kind_raw)
                    continue;
                old_slot.at(old_matched) = true;
                birth = old_slot.at(old_births);
                break;
            }
        }
        slot.at(reg.birth_generations).store(birth, std::memory_order_relaxed);
        slot.at(reg.capacities).store(capacities[slot.index()], std::memory_order_relaxed);
        slot.at(reg.identities).store(identities[slot.index()], std::memory_order_relaxed);
        slot.at(reg.kinds).store(kind_raw, std::memory_order_relaxed);
    }
    reg.count.store(bounded_count.value(), std::memory_order_relaxed);
    reg.owner.store(reinterpret_cast<uintptr_t>(owner), std::memory_order_relaxed);
    reg.generation.store(next_gen, std::memory_order_release);
}

inline void cidr_set_registry_publish(const i64* capacities,
                                      const u64* identities,
                                      const CidrSetKind* kinds,
                                      i64 count,
                                      const void* owner = nullptr,
                                      const u64* preserved_births = nullptr) {
    auto& reg = cidr_set_registry();
    cidr_set_registry_lock_writer(reg);
    cidr_set_registry_publish_locked(
        reg, capacities, identities, kinds, count, owner, preserved_births);
    cidr_set_registry_unlock_writer(reg);
}

[[nodiscard]] inline bool cidr_set_registry_unpublish_if_owner(const void* owner) {
    if (owner == nullptr) return false;
    auto& reg = cidr_set_registry();
    cidr_set_registry_lock_writer(reg);
    if (reg.owner.load(std::memory_order_relaxed) != reinterpret_cast<uintptr_t>(owner)) {
        cidr_set_registry_unlock_writer(reg);
        return false;
    }
    cidr_set_registry_publish_locked(reg, nullptr, nullptr, nullptr, 0, nullptr);
    cidr_set_registry_unlock_writer(reg);
    return true;
}

}  // namespace rut
