#include "rut/runtime/route_art.h"

#include "rut/common/checked_arithmetic.h"
#include "rut/common/range_int.h"
#include "rut/common/trap.h"
#include "rut/runtime/route_canon.h"
#include "safecpp/checked_index_range.h"

namespace rut {

namespace {

[[nodiscard]] inline bool advance_edge_end(StrLength cursor,
                                           StrLength edge_len,
                                           StrLength limit,
                                           StrLength* out) {
    i64 sum = 0;
    if (add_overflow(cursor.value(), edge_len.value(), &sum) || !out->try_set(sum) ||
        out->value() > limit.value())
        return false;
    return true;
}

template <i64 Capacity>
[[nodiscard]] range_int<0, Capacity> checked_art_slot(i64 count) {
    range_int<0, Capacity> slot;
    if (!slot.try_set(count)) RUT_TRAP("ART count exceeds its node capacity");
    return slot;
}

// insert() canonicalizes the registered route path through the same
// shared helper that the request side uses, so a route registered
// as "/api" and a request canon "api" land on the same trie key.
// Shared with route_canon.h's finalize_path_canonical() — strips
// the entire leading-'/' run and the trailing-'/' run. match() does
// not need this because it consumes already-canonical input
// (RouteConfig::match canonicalizes once at dispatch entry; the
// HTTP parser populates path_canon via finalize_path_canonical).

// Per-type find_child. Inlined into the descent loop below.
ArtChildRef find_in_n4(const ArtNode4& n, u8 b) {
    const i64 child_count = range_int{n.child_count}.value();
    for (::safecpp::range_int<0> i; i < child_count; ++i) {
        if (n.keys[i.index()] == b) return n.children[i.index()];
    }
    return kArtInvalidChildRef;
}

ArtChildRef find_in_n16(const ArtNode16& n, u8 b) {
    // Linear scan — at ≤16 entries this is competitive with the
    // SIMD-accelerated standard-ART approach and stays portable.
    // Switch to PCMPEQB if a bench ever shows this loop on top.
    const i64 child_count = range_int{n.child_count}.value();
    for (::safecpp::range_int<0> i; i < child_count; ++i) {
        if (n.keys[i.index()] == b) return n.children[i.index()];
    }
    return kArtInvalidChildRef;
}

ArtChildRef find_in_n48(const ArtNode48& n, u8 b) {
    range_int<1, 49> idx_1based;
    if (!idx_1based.try_set(n.child_index[b])) return kArtInvalidChildRef;
    return (idx_1based - range_constant<1>()).at(n.children);
}

ArtChildRef find_in_n256(const ArtNode256& n, u8 b) {
    return n.children[b];
}

}  // namespace

void ArtTrie::clear() {
    n4_pool_len_ = 0;
    n16_pool_len_ = 0;
    n48_pool_len_ = 0;
    n256_pool_len_ = 0;
    // Seed the root as a fresh Node4 at slot 0.
    n4_pool_[0] = ArtNode4{};
    n4_pool_len_ = 1;
    root_ref_ = art_pack(kArtN4, 0);
    is_uniform_n4_ = true;
}

ArtNodeHeader& ArtTrie::header(ArtChildRef ref) {
    const u16 i = art_idx(ref);
    switch (art_type(ref)) {
        case kArtN4:
            return n4_pool_[i].hdr;
        case kArtN16:
            return n16_pool_[i].hdr;
        case kArtN48:
            return n48_pool_[i].hdr;
        case kArtN256:
            return n256_pool_[i].hdr;
    }
    __builtin_unreachable();
}

const ArtNodeHeader& ArtTrie::header(ArtChildRef ref) const {
    const u16 i = art_idx(ref);
    switch (art_type(ref)) {
        case kArtN4:
            return n4_pool_[i].hdr;
        case kArtN16:
            return n16_pool_[i].hdr;
        case kArtN48:
            return n48_pool_[i].hdr;
        case kArtN256:
            return n256_pool_[i].hdr;
    }
    __builtin_unreachable();
}

ArtChildRef ArtTrie::find_child(ArtChildRef parent, u8 b) const {
    const u16 i = art_idx(parent);
    switch (art_type(parent)) {
        case kArtN4:
            return find_in_n4(n4_pool_[i], b);
        case kArtN16:
            return find_in_n16(n16_pool_[i], b);
        case kArtN48:
            return find_in_n48(n48_pool_[i], b);
        case kArtN256:
            return find_in_n256(n256_pool_[i], b);
    }
    __builtin_unreachable();
}

[[nodiscard]] u16 ArtTrie::pick_terminal(const ArtNodeHeader& h, i64 slot) {
    range_int<0, kMethodSlots> checked_slot;
    if (checked_slot.try_set(slot) && checked_slot.value() != 0 &&
        h.route_idx_by_method[checked_slot.index()] != TrieNode::kInvalidRoute) {
        return h.route_idx_by_method[checked_slot.index()];
    }
    return h.route_idx_by_method[0];
}

ArtChildRef ArtTrie::alloc_n4() {
    if (n4_pool_len_ >= kMaxN4) return kArtInvalidChildRef;
    const auto index = checked_art_slot<kMaxN4>(n4_pool_len_);
    n4_pool_len_ = (index + range_constant<1>()).to<decltype(n4_pool_len_)>();
    index.at(n4_pool_) = ArtNode4{};
    return art_pack(kArtN4, index.to<ArtChildRef>());
}

ArtChildRef ArtTrie::alloc_n16() {
    if (n16_pool_len_ >= kMaxN16) return kArtInvalidChildRef;
    const auto index = checked_art_slot<kMaxN16>(n16_pool_len_);
    n16_pool_len_ = (index + range_constant<1>()).to<decltype(n16_pool_len_)>();
    index.at(n16_pool_) = ArtNode16{};
    is_uniform_n4_ = false;
    return art_pack(kArtN16, index.to<ArtChildRef>());
}

ArtChildRef ArtTrie::alloc_n48() {
    if (n48_pool_len_ >= kMaxN48) return kArtInvalidChildRef;
    const auto index = checked_art_slot<kMaxN48>(n48_pool_len_);
    n48_pool_len_ = (index + range_constant<1>()).to<decltype(n48_pool_len_)>();
    index.at(n48_pool_) = ArtNode48{};
    is_uniform_n4_ = false;
    return art_pack(kArtN48, index.to<ArtChildRef>());
}

ArtChildRef ArtTrie::alloc_n256() {
    if (n256_pool_len_ >= kMaxN256) return kArtInvalidChildRef;
    const auto index = checked_art_slot<kMaxN256>(n256_pool_len_);
    n256_pool_len_ = (index + range_constant<1>()).to<decltype(n256_pool_len_)>();
    index.at(n256_pool_) = ArtNode256{};
    is_uniform_n4_ = false;
    return art_pack(kArtN256, index.to<ArtChildRef>());
}

ArtChildRef ArtTrie::add_child(ArtChildRef parent, u8 b, ArtChildRef child) {
    const u16 pi = art_idx(parent);
    switch (art_type(parent)) {
        case kArtN4: {
            ArtNode4& n = n4_pool_[pi];
            if (n.child_count < 4) {
                const auto index = checked_art_slot<4>(n.child_count);
                n.child_count = (index + range_constant<1>()).to<decltype(n.child_count)>();
                index.at(n.keys) = b;
                index.at(n.children) = child;
                return parent;
            }
            // Upgrade to Node16. Allocate fresh, copy state.
            const ArtChildRef new_ref = alloc_n16();
            if (new_ref == kArtInvalidChildRef) return kArtInvalidChildRef;
            ArtNode16& n16 = n16_pool_[art_idx(new_ref)];
            n16.hdr = n.hdr;
            for (const auto k : ::safecpp::checked_index_range<4>::constant<4>()) {
                n16.keys[k.index()] = n.keys[k.index()];
                n16.children[k.index()] = n.children[k.index()];
            }
            n16.keys[4] = b;
            n16.children[4] = child;
            n16.child_count = 5;
            return new_ref;
        }
        case kArtN16: {
            ArtNode16& n = n16_pool_[pi];
            if (n.child_count < 16) {
                const auto index = checked_art_slot<16>(n.child_count);
                n.child_count = (index + range_constant<1>()).to<decltype(n.child_count)>();
                index.at(n.keys) = b;
                index.at(n.children) = child;
                return parent;
            }
            const ArtChildRef new_ref = alloc_n48();
            if (new_ref == kArtInvalidChildRef) return kArtInvalidChildRef;
            ArtNode48& n48 = n48_pool_[art_idx(new_ref)];
            n48.hdr = n.hdr;
            for (range_int<0, 16> k;;) {
                k.at(n48.children) = k.at(n.children);
                const auto slot1 = k + range_constant<1>();
                range_int{k.at(n.keys)}.at(n48.child_index) = slot1.to<decltype(n48.child_count)>();
                if (!k.try_set(slot1.value())) break;
            }
            n48.children[16] = child;
            n48.child_index[b] = 17;
            n48.child_count = 17;
            return new_ref;
        }
        case kArtN48: {
            ArtNode48& n = n48_pool_[pi];
            if (n.child_count < 48) {
                const auto slot = checked_art_slot<48>(n.child_count);
                n.child_count = (slot + range_constant<1>()).to<decltype(n.child_count)>();
                slot.at(n.children) = child;
                range_int{b}.at(n.child_index) =
                    (slot + range_constant<1>()).to<decltype(n.child_count)>();
                return parent;
            }
            const ArtChildRef new_ref = alloc_n256();
            if (new_ref == kArtInvalidChildRef) return kArtInvalidChildRef;
            ArtNode256& n256 = n256_pool_[art_idx(new_ref)];
            n256.hdr = n.hdr;
            for (const auto byte : ::safecpp::checked_index_range<256>::constant<256>()) {
                range_int<1, 49> slot1;
                if (slot1.try_set(n.child_index[byte.index()])) {
                    n256.children[byte.index()] = (slot1 - range_constant<1>()).at(n.children);
                }
            }
            n256.children[b] = child;
            n256.child_count = 49;
            return new_ref;
        }
        case kArtN256: {
            ArtNode256& n = n256_pool_[pi];
            // Caller guarantees b is unseen, so this is always an
            // append (no overwrite of an existing child slot).
            const auto count = checked_art_slot<256>(n.child_count);
            range_int{b}.at(n.children) = child;
            n.child_count = (count + range_constant<1>()).to<decltype(n.child_count)>();
            return parent;
        }
    }
    __builtin_unreachable();
}

bool ArtTrie::insert(Str path, u8 method_char, u16 route_idx) {
    const u32 slot = method_slot(method_char);
    if (slot == kMethodSlotInvalid) return false;

    const Str p = finalize_path_canonical(path.ptr, path.len.value());

    // Atomic insert — snapshot all four pools + the root_ref_ so any
    // allocation failure during descent rolls the trie back to pre-
    // insert state. Snapshot stack reservation equals the sum of the
    // four full-capacity pool arrays — ~35 KB at the current cap
    // configuration documented in route_art.h. Tiny next to a default
    // 8 MB pthread stack;
    // dominated by the live data we'd need to copy out anyway if we
    // tried to shrink the snapshot to live-prefix only.
    const u32 saved_n4_len = n4_pool_len_;
    const u32 saved_n16_len = n16_pool_len_;
    const u32 saved_n48_len = n48_pool_len_;
    const u32 saved_n256_len = n256_pool_len_;
    const ArtChildRef saved_root = root_ref_;
    const bool saved_is_uniform_n4 = is_uniform_n4_;
    ArtNode4 saved_n4[kMaxN4];
    ArtNode16 saved_n16[kMaxN16];
    ArtNode48 saved_n48[kMaxN48];
    ArtNode256 saved_n256[kMaxN256];
    for (::safecpp::range_int<0, __int128_t{kMaxN4} + 1> i; i < saved_n4_len; ++i)
        saved_n4[i.index()] = n4_pool_[i.index()];
    for (::safecpp::range_int<0, __int128_t{kMaxN16} + 1> i; i < saved_n16_len; ++i)
        saved_n16[i.index()] = n16_pool_[i.index()];
    for (::safecpp::range_int<0, __int128_t{kMaxN48} + 1> i; i < saved_n48_len; ++i)
        saved_n48[i.index()] = n48_pool_[i.index()];
    for (::safecpp::range_int<0, __int128_t{kMaxN256} + 1> i; i < saved_n256_len; ++i)
        saved_n256[i.index()] = n256_pool_[i.index()];

    auto rollback = [&]() {
        for (::safecpp::range_int<0, __int128_t{kMaxN4} + 1> i; i < saved_n4_len; ++i)
            n4_pool_[i.index()] = saved_n4[i.index()];
        for (::safecpp::range_int<0, __int128_t{kMaxN16} + 1> i; i < saved_n16_len; ++i)
            n16_pool_[i.index()] = saved_n16[i.index()];
        for (::safecpp::range_int<0, __int128_t{kMaxN48} + 1> i; i < saved_n48_len; ++i)
            n48_pool_[i.index()] = saved_n48[i.index()];
        for (::safecpp::range_int<0, __int128_t{kMaxN256} + 1> i; i < saved_n256_len; ++i)
            n256_pool_[i.index()] = saved_n256[i.index()];
        n4_pool_len_ = saved_n4_len;
        n16_pool_len_ = saved_n16_len;
        n48_pool_len_ = saved_n48_len;
        n256_pool_len_ = saved_n256_len;
        root_ref_ = saved_root;
        is_uniform_n4_ = saved_is_uniform_n4;
    };

    // We descend through the trie. At each step we may need to
    // upgrade the parent node type (Node4→16→48→256) which produces
    // a new ref; we then have to write that new ref back into the
    // slot that was holding `cur`. We track that slot as a "patch
    // site" — a pointer into either &root_ref_ (when cur is the root)
    // or the corresponding child slot in cur's parent.
    //
    // The pools (n4_pool_, n16_pool_, n48_pool_, n256_pool_) are fixed
    // arrays sized at compile time, so interior pointers into them are
    // stable across allocations: we can safely capture and reuse a
    // child slot pointer through subsequent inserts.

    using StrByteIndex = range_int<0, INT64_MAX>;
    const auto p_last = p.len - range_constant<1>();
    ArtChildRef cur = root_ref_;
    ArtChildRef* cur_patch_site = &root_ref_;
    StrLength i;
    StrByteIndex p_byte;
    while (p_byte.try_set_at_most(i, p_last)) {
        const u8 b = byte_value(p.ptr[p_byte.index()]);
        const ArtChildRef child = find_child(cur, b);
        if (child == kArtInvalidChildRef) {
            // No matching child — append a leaf with the rest of the
            // path as its edge. Always a Node4 (zero children, fits).
            const ArtChildRef leaf = alloc_n4();
            if (leaf == kArtInvalidChildRef) {
                rollback();
                return false;
            }
            n4_pool_[art_idx(leaf)].hdr.edge = p.slice(i.value(), p.len.value());

            const ArtChildRef new_parent = add_child(cur, b, leaf);
            if (new_parent == kArtInvalidChildRef) {
                rollback();
                return false;
            }
            if (new_parent != cur) {
                // Parent upgraded — rewrite the slot that was pointing
                // at cur (either &root_ref_ or a slot in the grandparent)
                // to point at the new, upgraded node.
                *cur_patch_site = new_parent;
            }
            cur = leaf;
            i = p.len;
            break;
        }
        // Match as many bytes of the existing edge as possible.
        const Str e = header(child).edge;
        const auto e_last = e.len - range_constant<1>();
        StrLength k;
        auto cursor = i;
        StrByteIndex e_byte, c_byte;
        while (e_byte.try_set_at_most(k, e_last) && c_byte.try_set_at_most(cursor, p_last) &&
               e.ptr[e_byte.index()] == p.ptr[c_byte.index()]) {
            k = e_byte + range_constant<1>();
            cursor = c_byte + range_constant<1>();
        }
        if (k == e.len.value()) {
            // Full edge match — descend. Capture the slot in cur that
            // holds `child` so a future upgrade of child's children can
            // patch back through it. Pool arrays don't move, so the
            // pointer is stable for the rest of insert(). For Node4/16
            // we scan keys[] for byte b; for Node48 we use child_index[b]
            // - 1; for Node256 we index by b directly.
            ArtChildRef* site = nullptr;
            const u16 ci = art_idx(cur);
            switch (art_type(cur)) {
                case kArtN4: {
                    ArtNode4& n = n4_pool_[ci];
                    const i64 child_count = range_int{n.child_count}.value();
                    for (::safecpp::range_int<0> j; j < child_count; ++j) {
                        if (n.keys[j.index()] == b) {
                            site = &n.children[j.index()];
                            break;
                        }
                    }
                    break;
                }
                case kArtN16: {
                    ArtNode16& n = n16_pool_[ci];
                    const i64 child_count = range_int{n.child_count}.value();
                    for (::safecpp::range_int<0> j; j < child_count; ++j) {
                        if (n.keys[j.index()] == b) {
                            site = &n.children[j.index()];
                            break;
                        }
                    }
                    break;
                }
                case kArtN48: {
                    ArtNode48& n = n48_pool_[ci];
                    range_int<1, 49> slot1;
                    if (!slot1.try_set(n.child_index[b]))
                        RUT_TRAP("ART N48 child index out of range");
                    site = &(slot1 - range_constant<1>()).at(n.children);
                    break;
                }
                case kArtN256: {
                    ArtNode256& n = n256_pool_[ci];
                    site = &n.children[b];
                    break;
                }
            }
            cur_patch_site = site;
            cur = child;
            i = cursor;
            continue;
        }
        // Partial match — split the existing child's edge at byte k.
        // The original child becomes the SHARED-PREFIX node (edge
        // truncated to [0, k), terminals cleared, children replaced
        // with [tail, new_leaf]). A new tail node takes the original's
        // post-split edge tail [k, e.len), terminals, and children.
        const ArtChildRef tail = alloc_n4();
        if (tail == kArtInvalidChildRef) {
            rollback();
            return false;
        }
        // Copy original child's terminals and children into `tail`,
        // then clear them on the original. The "tail" has whatever
        // children the original had — fan-out is preserved across
        // the split, so we may need to upgrade `tail` to match
        // original's type. To keep the split simple we always make
        // tail a Node4 at first and `add_child` the original's
        // children onto it; this auto-upgrades as needed.
        ArtNode4& tail_node = n4_pool_[art_idx(tail)];
        tail_node.hdr.edge = e.slice(k.value(), e.len.value());
        // Copy header fields (terminals) from original's header.
        for (::safecpp::range_int<0, __int128_t{kMethodSlots} + 1> m; m < kMethodSlots; ++m) {
            tail_node.hdr.route_idx_by_method[m.index()] =
                header(child).route_idx_by_method[m.index()];
        }
        // Move the original's children to the tail. Iterate per-type
        // so we visit each (key, child) pair exactly once, then
        // clear on the original after.
        ArtChildRef tail_ref = tail;
        const u16 chi = art_idx(child);
        switch (art_type(child)) {
            case kArtN4: {
                ArtNode4& n = n4_pool_[chi];
                const i64 child_count = range_int{n.child_count}.value();
                for (::safecpp::range_int<0> j; j < child_count; ++j) {
                    tail_ref = add_child(tail_ref, n.keys[j.index()], n.children[j.index()]);
                    if (tail_ref == kArtInvalidChildRef) {
                        rollback();
                        return false;
                    }
                }
                break;
            }
            case kArtN16: {
                ArtNode16& n = n16_pool_[chi];
                const i64 child_count = range_int{n.child_count}.value();
                for (::safecpp::range_int<0> j; j < child_count; ++j) {
                    tail_ref = add_child(tail_ref, n.keys[j.index()], n.children[j.index()]);
                    if (tail_ref == kArtInvalidChildRef) {
                        rollback();
                        return false;
                    }
                }
                break;
            }
            case kArtN48: {
                ArtNode48& n = n48_pool_[chi];
                for (const auto byte : ::safecpp::checked_index_range<256>::constant<256>()) {
                    const u8 slot1 = n.child_index[byte.index()];
                    if (slot1 == 0) continue;
                    range_int<0, 256> key;
                    if (!key.try_set(byte.value())) {
                        rollback();
                        return false;
                    }
                    const i64 slot = (range_int{slot1} - range_constant<1>()).value();
                    tail_ref = add_child(tail_ref, key.to<u8>(), n.children[slot]);
                    if (tail_ref == kArtInvalidChildRef) {
                        rollback();
                        return false;
                    }
                }
                break;
            }
            case kArtN256: {
                ArtNode256& n = n256_pool_[chi];
                for (const auto byte : ::safecpp::checked_index_range<256>::constant<256>()) {
                    if (n.children[byte.index()] == kArtInvalidChildRef) continue;
                    tail_ref = add_child(tail_ref,
                                         bounded_remainder<256>(byte.to<unsigned>()).to<u8>(),
                                         n.children[byte.index()]);
                    if (tail_ref == kArtInvalidChildRef) {
                        rollback();
                        return false;
                    }
                }
                break;
            }
        }

        // Clear original's terminals + children, set its edge to
        // shared prefix, install tail as its only child for byte
        // e.ptr[k]. The "original" stays the same node ref so the
        // parent's pointer remains valid.
        switch (art_type(child)) {
            case kArtN4: {
                ArtNode4& n = n4_pool_[chi];
                n = ArtNode4{};
                n.hdr.edge = Str{e.ptr, k};
                break;
            }
            case kArtN16: {
                ArtNode16& n = n16_pool_[chi];
                n = ArtNode16{};
                n.hdr.edge = Str{e.ptr, k};
                break;
            }
            case kArtN48: {
                ArtNode48& n = n48_pool_[chi];
                n = ArtNode48{};
                n.hdr.edge = Str{e.ptr, k};
                break;
            }
            case kArtN256: {
                ArtNode256& n = n256_pool_[chi];
                n = ArtNode256{};
                n.hdr.edge = Str{e.ptr, k};
                break;
            }
        }
        // Re-add the tail (and possibly the new leaf below) to the
        // truncated original. add_child may upgrade the original's
        // type — propagate that to the patch site.
        StrByteIndex split_byte;
        if (!split_byte.try_set_at_most(k, e_last)) {
            rollback();
            return false;
        }
        ArtChildRef new_child_ref =
            add_child(child, byte_value(e.ptr[split_byte.index()]), tail_ref);
        if (new_child_ref == kArtInvalidChildRef) {
            rollback();
            return false;
        }
        if (new_child_ref != child) {
            *cur_patch_site = new_child_ref;
        }
        // The post-split path either continues (new path has more
        // bytes after the split point) or ends right here (new path
        // ends at the split). Loop body re-reads `cur` to decide.
        cur = new_child_ref;
        i = cursor;
        // cur_patch_site still points at the parent's slot holding the replacement.
    }

    // Set the per-method terminal slot at `cur`. First-insert-wins.
    ArtNodeHeader& h = header(cur);
    if (h.route_idx_by_method[slot] == TrieNode::kInvalidRoute) {
        h.route_idx_by_method[slot] = route_idx;
    }
    return true;
}

u16 ArtTrie::match(Str path, u8 method_char) const {
    // Convenience wrapper for direct callers (tests, ad-hoc usage).
    // Canonicalizes input then delegates to match_canonical. The
    // production hot path (RouteConfig::match) calls match_canonical
    // directly to skip the redundant canon scan.
    if (path.len.value() == 0 || path.ptr[0] != '/') return TrieNode::kInvalidRoute;
    return match_canonical(canonicalize_request(path), method_char);
}

u16 ArtTrie::match_canonical(Str path, u8 method_char) const {
    const u32 want_slot = method_slot(method_char);
    if (want_slot == kMethodSlotInvalid) return TrieNode::kInvalidRoute;
    range_int<0, kRouteMethodSlots> slot;
    if (!slot.try_set(want_slot)) return TrieNode::kInvalidRoute;
    return match_canonical_key(path, slot.to<u8>());
}

u16 ArtTrie::match_canonical_key(Str path, u8 method_key) const {
    const u32 want_slot = method_key_slot(method_key);
    if (want_slot == kMethodSlotInvalid) return TrieNode::kInvalidRoute;

    const Str p = path;
    using StrByteIndex = range_int<0, INT64_MAX>;
    const auto p_last = p.len - range_constant<1>();

    // Fast path: when the trie is 100% Node4 (the common case for
    // realistic SaaS configs — fan-out 1-3 at almost every node),
    // skip all type switches and run a tight homogeneous loop. This
    // is structurally equivalent to ByteRadixTrie::match's inner
    // loop and closes the bench gap on the saas shape (otherwise
    // the polymorphic descent paid 2 indirect-branches per step).
    // is_uniform_n4_ is set true on clear() and cleared the first
    // time alloc_n16/48/256 succeeds.
    if (is_uniform_n4_) {
        const ArtNode4& root = n4_pool_[art_idx(root_ref_)];
        u16 best =
            (want_slot != 0 && root.hdr.route_idx_by_method[want_slot] != TrieNode::kInvalidRoute)
                ? root.hdr.route_idx_by_method[want_slot]
                : root.hdr.route_idx_by_method[0];
        u16 cur_idx = art_idx(root_ref_);
        StrLength i;
        StrByteIndex p_byte;
        while (p_byte.try_set_at_most(i, p_last)) {
            const u8 b = byte_value(p.ptr[p_byte.index()]);
            const ArtNode4& parent = n4_pool_[cur_idx];
            ArtChildRef child = kArtInvalidChildRef;
            const i64 child_count = range_int{parent.child_count}.value();
            for (::safecpp::range_int<0> j; j < child_count; ++j) {
                if (parent.keys[j.index()] == b) {
                    child = parent.children[j.index()];
                    break;
                }
            }
            if (child == kArtInvalidChildRef) return best;
            const ArtNode4& cn = n4_pool_[art_idx(child)];
            const Str e = cn.hdr.edge;
            StrLength end;
            if (!advance_edge_end(i, e.len, p.len, &end)) return best;
            if (!e.eq(Str{p.ptr + p_byte.index(), e.len})) return best;
            cur_idx = art_idx(child);
            i = end;
            const u16 cand =
                (want_slot != 0 && cn.hdr.route_idx_by_method[want_slot] != TrieNode::kInvalidRoute)
                    ? cn.hdr.route_idx_by_method[want_slot]
                    : cn.hdr.route_idx_by_method[0];
            StrByteIndex next_byte;
            if (cand != TrieNode::kInvalidRoute &&
                (match_mode_ == ArtMatchMode::BytePrefix || !next_byte.try_set_at_most(i, p_last) ||
                 p.ptr[next_byte.index()] == '/'))
                best = cand;
        }
        return best;
    }

    // General path — heterogeneous node types. Each descent step
    // needs three pieces of information from the CURRENT node —
    // find_child, header.edge, and pick_terminal. Doing them as
    // three separate switch-on-type calls (the "obvious" structure)
    // compiles to three independent branches per step, ~3× the
    // dispatch overhead vs a homogeneous node. We collapse them
    // into ONE switch per iteration that sets up `child` from the
    // parent and reads the child's header inline.
    ArtChildRef cur = root_ref_;
    u16 best = pick_terminal(header(cur), want_slot);
    StrLength i;
    // The general path uses inline `if (type == kArtN4) { fast } else
    // { switch }` checks. Realistic SaaS configs are ~95% Node4 with
    // an upgraded root — the if-N4 branch becomes predicted-taken
    // after the first iteration and runs at homogeneous-loop speed.
    // Bench data: this two-step optimization closes the saas gap
    // from -27% to within ~5% of ByteRadix.
    StrByteIndex p_byte;
    while (p_byte.try_set_at_most(i, p_last)) {
        const u8 b = byte_value(p.ptr[p_byte.index()]);

        ArtChildRef child = kArtInvalidChildRef;
        const u16 ci = art_idx(cur);
        if (art_type(cur) == kArtN4) [[likely]] {
            const ArtNode4& n = n4_pool_[ci];
            const i64 child_count = range_int{n.child_count}.value();
            for (::safecpp::range_int<0> j; j < child_count; ++j) {
                if (n.keys[j.index()] == b) {
                    child = n.children[j.index()];
                    break;
                }
            }
        } else {
            switch (art_type(cur)) {
                case kArtN4:
                    __builtin_unreachable();
                case kArtN16: {
                    const ArtNode16& n = n16_pool_[ci];
                    const i64 child_count = range_int{n.child_count}.value();
                    for (::safecpp::range_int<0> j; j < child_count; ++j) {
                        if (n.keys[j.index()] == b) {
                            child = n.children[j.index()];
                            break;
                        }
                    }
                    break;
                }
                case kArtN48: {
                    const ArtNode48& n = n48_pool_[ci];
                    range_int<1, 49> idx1;
                    if (idx1.try_set(n.child_index[b]))
                        child = (idx1 - range_constant<1>()).at(n.children);
                    break;
                }
                case kArtN256: {
                    child = n256_pool_[ci].children[b];
                    break;
                }
            }
        }
        if (child == kArtInvalidChildRef) break;

        // Read child's header — same N4 fast path. The first
        // iteration may hit a non-N4 root child (e.g., Node16 root
        // promoted from saas top-level fan-out), but subsequent
        // descent steps land in N4 land 95% of the time.
        Str child_edge;
        const u16* child_terminals = nullptr;
        const u16 chi = art_idx(child);
        if (art_type(child) == kArtN4) [[likely]] {
            const ArtNode4& cn = n4_pool_[chi];
            child_edge = cn.hdr.edge;
            child_terminals = cn.hdr.route_idx_by_method;
        } else {
            switch (art_type(child)) {
                case kArtN4:
                    __builtin_unreachable();
                case kArtN16: {
                    child_edge = n16_pool_[chi].hdr.edge;
                    child_terminals = n16_pool_[chi].hdr.route_idx_by_method;
                    break;
                }
                case kArtN48: {
                    child_edge = n48_pool_[chi].hdr.edge;
                    child_terminals = n48_pool_[chi].hdr.route_idx_by_method;
                    break;
                }
                case kArtN256: {
                    child_edge = n256_pool_[chi].hdr.edge;
                    child_terminals = n256_pool_[chi].hdr.route_idx_by_method;
                    break;
                }
            }
        }

        StrLength end;
        if (!advance_edge_end(i, child_edge.len, p.len, &end)) break;
        if (!child_edge.eq(Str{p.ptr + p_byte.index(), child_edge.len})) return best;
        cur = child;
        i = end;
        const u16 candidate =
            (want_slot != 0 && child_terminals[want_slot] != TrieNode::kInvalidRoute)
                ? child_terminals[want_slot]
                : child_terminals[0];
        StrByteIndex next_byte;
        if (candidate != TrieNode::kInvalidRoute &&
            (match_mode_ == ArtMatchMode::BytePrefix || !next_byte.try_set_at_most(i, p_last) ||
             p.ptr[next_byte.index()] == '/'))
            best = candidate;
    }
    return best;
}

}  // namespace rut
