#include "rut/runtime/route_trie.h"

#include "rut/common/range_int.h"
#include "rut/common/trap.h"
#include "rut/common/types.h"
#include "rut/runtime/route_params.h"

namespace rut {

// ---------------------------------------------------------------------------
// Path tokenization — encodes the normalization policies
// ---------------------------------------------------------------------------
//   P1a: drop empty segments (consecutive '/' collapse; leading '/' yields
//        no segment)
//   P2a: trailing '/' is equivalent to no trailing '/' — falls out of P1a
//        once the trailing empty run is skipped
//   P3a: case-sensitive — bytes are preserved verbatim, no tolower
//
// Return the number of retained segments. Registration uses a sentinel
// when storage fills so a truncated path cannot create a route.
[[nodiscard]] u32 RouteTrie::tokenize_segments(Str path,
                                               FixedVec<Str, kMaxPathSegments>& out,
                                               SegmentLimit limit) {
    // Pure segment split — query/fragment stripping is the caller's
    // job. Routes arrive here via RouteConfig::add_* which already
    // rejected inputs containing '?' / '#', so insert() sees a clean
    // path. Incoming requests go through match(), which shortens the
    // Str above any '?' / '#' before calling tokenize. Keeping
    // tokenize pure means the insert-vs-match round-trip always
    // agrees on what a segment is: bytes between slashes.
    constexpr auto kSegmentLimitExceeded =
        range_int<__int128_t{kMaxPathSegments} + 1,
                  range_int{kMaxPathSegments}.template to<i64>() + 2>{}
            .to<u32>();
    constexpr auto kOne = range_constant<1>();
    StrLength start;
    for (range_int<0, INT64_MAX> slot; slot < path.len.value();) {
        const StrLength next = slot + kOne;
        if (path.ptr[slot.index()] == '/') {
            if (slot > start.value() && !out.push(path.slice(start.value(), slot.value())))
                return limit == SegmentLimit::KeepPrefix ? out.len : kSegmentLimitExceeded;
            start = next;
        }
        if (!slot.try_set(next.value())) break;
    }
    if (path.len > start.value() && !out.push(path.slice(start.value(), path.len.value())))
        return limit == SegmentLimit::KeepPrefix ? out.len : kSegmentLimitExceeded;
    return out.len;
}

// ---------------------------------------------------------------------------
// Trie storage and lookup helpers
// ---------------------------------------------------------------------------

void RouteTrie::clear() {
    nodes.len = 0;
    method_mask_ = 0;
    needs_backtracking_ = false;
    TrieNode root{};
    [[maybe_unused]] bool ok = nodes.push(root);
    // push cannot fail on a fresh FixedVec; nodes starts empty.
}

[[nodiscard]] u16 RouteTrie::find_literal_child(u16 parent, Str segment) const {
    if (segment.len.value() == 0) return TrieNode::kInvalidNodeIdx;
    u16 child = nodes[parent].first_literal;
    while (child != TrieNode::kInvalidNodeIdx) {
        if (nodes[child].segment.eq(segment)) return child;
        child = nodes[child].next_sibling;
    }
    return TrieNode::kInvalidNodeIdx;
}

[[nodiscard]] u16 RouteTrie::find_child_with_tail(u16 parent,
                                                  Str segment,
                                                  bool is_param,
                                                  u16* out_tail) const {
    u16 tail = TrieNode::kInvalidNodeIdx;
    if (segment.len.value() == 0) {
        if (out_tail) *out_tail = tail;
        return TrieNode::kInvalidNodeIdx;
    }
    u16 child = is_param ? nodes[parent].first_param : nodes[parent].first_literal;
    while (child != TrieNode::kInvalidNodeIdx) {
        if (nodes[child].segment.eq(segment)) {
            if (out_tail) *out_tail = tail;
            return child;
        }
        tail = child;
        child = nodes[child].next_sibling;
    }
    if (out_tail) *out_tail = tail;
    return TrieNode::kInvalidNodeIdx;
}

bool RouteTrie::is_param_segment(Str segment) {
    return segment.len.value() > 0 && segment.ptr[0] == ':';
}

bool RouteTrie::insert(Str path, u8 method_char, u16 route_idx) {
    // Reject unsupported method bytes up-front. An earlier revision
    // fell back to slot 0 ("any") for unknown chars, which would
    // silently broaden a route's method filter; fail fast instead so
    // callers notice (Codex P2 on #41).
    const u32 slot = method_slot(method_char);
    static_assert(kMethodSlots <= 16);
    range_int<0, kMethodSlots> bounded_slot;
    if (!bounded_slot.try_set(slot)) return false;
    u16 method_bit = 0;
    if (!range_int{bit_mask_at<unsigned>(bounded_slot)}.to(&method_bit)) return false;

    FixedVec<Str, kMaxPathSegments> segs{};
    const u32 n = tokenize_segments(path, segs, SegmentLimit::Reject);
    // Sentinel: a path with more segments than we can hold is rejected
    // at insert time. Silently truncating would create a route
    // registered at the wrong depth relative to what the user wrote.
    if (n > kMaxPathSegments) return false;

    // Snapshot state before any mutation so a mid-insert failure can
    // fully undo everything we've done so far.
    const u32 saved_nodes_len = nodes.len;
    struct PushedLink {
        u16 parent;
        u16 prev_sibling;
        bool is_param;
    };
    FixedVec<PushedLink, kMaxPathSegments> pushed_links{};

    auto rollback = [&]() {
        constexpr auto one = range_constant<1>();
        range_int<0, __int128_t{kMaxPathSegments} + 1> remaining;
        if (!remaining.try_set(pushed_links.len)) RUT_TRAP("Invalid route rollback link count");
        while (remaining != 0) {
            const auto link_slot = remaining.max(one) - one;
            remaining = link_slot;
            const PushedLink link = pushed_links[link_slot.index()];
            if (link.prev_sibling == TrieNode::kInvalidNodeIdx) {
                if (link.is_param)
                    nodes[link.parent].first_param = TrieNode::kInvalidNodeIdx;
                else
                    nodes[link.parent].first_literal = TrieNode::kInvalidNodeIdx;
            } else {
                nodes[link.prev_sibling].next_sibling = TrieNode::kInvalidNodeIdx;
            }
        }
        nodes.len = saved_nodes_len;
    };

    FixedVec<u16, range_int{kMaxPathSegments}.template to<i64>() + 1> visited;
    [[maybe_unused]] const bool kRootRecorded = visited.push(0);
    u16 cur = 0;  // root
    for (range_int<0, __int128_t{kMaxPathSegments} + 1> i; i < n; ++i) {
        range_int<0, kMaxPathSegments> seg_slot;
        if (!seg_slot.try_set(i.value())) {
            rollback();
            return false;
        }
        const Str seg = segs[seg_slot.index()];
        const bool param = is_param_segment(seg);
        u16 tail = TrieNode::kInvalidNodeIdx;
        u16 child = find_child_with_tail(cur, seg, param, &tail);
        if (child == TrieNode::kInvalidNodeIdx) {
            if (nodes.len >= kMaxNodes) {
                rollback();
                return false;
            }
            TrieNode nn{};
            nn.segment = seg;
            if (!nodes.push(nn)) {
                rollback();
                return false;
            }
            constexpr auto kOne = range_constant<1>();
            if (!(range_int{nodes.len} - kOne).to(&child)) {
                rollback();
                return false;
            }
            if (!pushed_links.push(PushedLink{cur, tail, param})) {
                rollback();
                return false;
            }
            if (tail == TrieNode::kInvalidNodeIdx) {
                if (param)
                    nodes[cur].first_param = child;
                else
                    nodes[cur].first_literal = child;
            } else {
                nodes[tail].next_sibling = child;
            }
        }
        cur = child;
        [[maybe_unused]] const bool kRecorded = visited.push(cur);
    }
    // Record at the terminal. First-insert-wins on the same (path, method)
    // pair — preserves the existing add-order semantics for duplicates.
    if (nodes[cur].route_idx_by_method[slot] == TrieNode::kInvalidRoute) {
        nodes[cur].route_idx_by_method[slot] = route_idx;
    }
    // Update backtracking flag after all fallible work succeeds.
    for (range_int<0, __int128_t{kMaxPathSegments} + 1> i; i < pushed_links.len; ++i) {
        range_int<0, kMaxPathSegments> link_slot;
        if (!link_slot.try_set(i.value()))
            RUT_TRAP("RouteTrie recorded parent index exceeds capacity");
        const auto& parent = nodes[pushed_links[link_slot.index()].parent];
        if (parent.first_param != TrieNode::kInvalidNodeIdx &&
            (nodes[parent.first_param].next_sibling != TrieNode::kInvalidNodeIdx ||
             parent.first_literal != TrieNode::kInvalidNodeIdx)) {
            needs_backtracking_ = true;
        }
    }
    for (range_int<0, __int128_t{kMaxPathSegments} + 2> i; i < visited.len; ++i) {
        range_int<0, __int128_t{kMaxPathSegments} + 1> visited_slot;
        if (!visited_slot.try_set(i.value()))
            RUT_TRAP("RouteTrie visited index exceeds path capacity");
        nodes[visited[visited_slot.index()]].method_mask |= method_bit;
    }
    method_mask_ |= method_bit;
    return true;
}

u16 RouteTrie::match(Str path, u8 method_char) const {
    // Unsupported method bytes can't match anything — bail before
    // touching the trie. Consistent with the insert-time rejection.
    const u32 want_slot = method_slot(method_char);
    range_int<0, kMethodSlots> slot;
    if (!slot.try_set(want_slot)) return TrieNode::kInvalidRoute;
    return match_key(path, slot.to<u8>());
}

u16 RouteTrie::match_key(Str path, u8 method_key) const {
    return match_key(path, method_key, nullptr, nullptr, 0);
}

u16 RouteTrie::match_key(Str path,
                         u8 method_key,
                         RouteParam* out_params,
                         u32* out_param_count,
                         u32 out_param_cap) const {
    if (out_param_count) *out_param_count = 0;
    const u32 want_slot = method_key_slot(method_key);
    range_int<0, kMethodSlots> bounded_slot;
    if (!bounded_slot.try_set(want_slot)) return TrieNode::kInvalidRoute;
    const auto kEligibleMethods = 1u | bit_mask_at<unsigned>(bounded_slot);
    if ((method_mask_ & kEligibleMethods) == 0) return TrieNode::kInvalidRoute;

    // Caller passes canonical input (PR #50 round 6 — RouteConfig::
    // match canonicalizes once at dispatch entry and rejects non-
    // origin-form targets there). The previous internal
    // canonicalization scan + origin-form guard moved to the caller.

    struct Terminal {
        u16 route_idx;
        bool method_specific;
    };
    auto pick_terminal = [](const TrieNode& node, u32 slot) -> Terminal {
        // Prefer a method-specific slot; fall back to slot 0 ("any").
        if (slot != 0 && node.route_idx_by_method[slot] != TrieNode::kInvalidRoute) {
            return {node.route_idx_by_method[slot], true};
        }
        return {node.route_idx_by_method[0], false};
    };

    // Literal siblings are mutually exclusive, as is a sole parameter child.
    // These deterministic trees need no backtracking even when they branch.
    // Stream the path and remember the deepest method-compatible terminal.
    if (!needs_backtracking_) {
        u16 current = 0;
        u16 winner = TrieNode::kInvalidRoute;
        StrLength position;
        range_int<0, __int128_t{kMaxRouteParams} + 1> captured;
        u32 winner_captures = 0;
        const u32 kCap = out_params && out_param_count
                             ? (out_param_cap < kMaxRouteParams ? out_param_cap : kMaxRouteParams)
                             : 0;
        for (;;) {
            const auto& node = nodes[current];
            const auto kTerminal = pick_terminal(node, want_slot);
            if (kTerminal.route_idx != TrieNode::kInvalidRoute) {
                winner = kTerminal.route_idx;
                winner_captures = captured.to<decltype(winner_captures)>();
            }
            // A leaf already decides this prefix match. Never scan the suffix
            // or tokenize unrelated segments after an early mismatch.
            if (!node.has_children()) break;
            const auto path_last = path.len - range_constant<1>();
            range_int<0, INT64_MAX> pos_byte;
            while (pos_byte.try_set_at_most(position, path_last) &&
                   path.ptr[pos_byte.index()] == '/')
                position = pos_byte + range_constant<1>();
            if (position == path.len.value()) break;
            const auto kStart = position;
            while (pos_byte.try_set_at_most(position, path_last) &&
                   path.ptr[pos_byte.index()] != '/')
                position = pos_byte + range_constant<1>();
            // The scan starts at kStart and only advances toward path.len.
            const Str kValue = path.slice(kStart.value(), position.value());
            u16 kChild = TrieNode::kInvalidNodeIdx;
            if (node.first_param != TrieNode::kInvalidNodeIdx) {
                kChild = node.first_param;
            } else if (node.first_literal != TrieNode::kInvalidNodeIdx &&
                       nodes[node.first_literal].next_sibling == TrieNode::kInvalidNodeIdx) {
                kChild = node.first_literal;
            } else {
                kChild = find_literal_child(current, kValue);
            }
            if (kChild == TrieNode::kInvalidNodeIdx) break;
            const Str kName = nodes[kChild].segment;
            if (is_param_segment(kName)) {
                if (captured < kCap) {
                    const Str name = kName.slice(1, kName.len.value());
                    out_params[(captured++).index()] =
                        RouteParam{name.ptr, name.len.value(), kValue.ptr, kValue.len.value()};
                }
            } else if (!kName.eq(kValue)) {
                break;
            }
            current = kChild;
        }
        // A deeper method-ineligible prefix may have written extra captures;
        // only the winning prefix's entries are part of the output.
        if (out_param_count) *out_param_count = winner_captures;
        return winner;
    }

    FixedVec<Str, kMaxPathSegments> segs;
    // On overflow the retained prefix still participates in catchall and
    // longest-prefix matching. Insert rejects routes beyond this depth.
    const u32 segment_count = tokenize_segments(path, segs, SegmentLimit::KeepPrefix);
    // Keep only the active DFS path, not a node-pool-sized collection of
    // copied capture arrays. Each pushed frame is initialized before reading.
    struct Frame {
        u16 node = 0;
        u16 next_param = TrieNode::kInvalidNodeIdx;
        decltype(out_param_cap) depth = 0;
        decltype(out_param_cap) static_segments = 0;
        u64 static_mask = 0;
        bool entered = false;
    };
    FixedVec<Frame, range_int{kMaxPathSegments}.template to<i64>() + 1> stack;
    [[maybe_unused]] const bool kPushed = stack.push(Frame{});

    struct Candidate {
        u16 route_idx = TrieNode::kInvalidRoute;
        u32 depth = 0;
        u32 static_segments = 0;
        u64 static_mask = 0;
        bool method_specific = false;
    };
    Candidate best{};
    u16 best_path[kMaxPathSegments];

    auto consider = [&](Terminal terminal, u32 depth, u32 static_segments, u64 static_mask) {
        if (terminal.route_idx == TrieNode::kInvalidRoute) return;
        if (best.route_idx == TrieNode::kInvalidRoute || depth > best.depth ||
            (depth == best.depth && static_segments > best.static_segments) ||
            (depth == best.depth && static_segments == best.static_segments &&
             static_mask > best.static_mask) ||
            (depth == best.depth && static_segments == best.static_segments &&
             static_mask == best.static_mask && terminal.method_specific &&
             !best.method_specific)) {
            best.route_idx = terminal.route_idx;
            best.depth = depth;
            best.static_segments = static_segments;
            best.static_mask = static_mask;
            best.method_specific = terminal.method_specific;
            // Record only node IDs for the winning path. Capture views are
            // materialized once, after the search, and only when requested.
            if (out_params && out_param_count && out_param_cap != 0 && depth != static_segments) {
                for (range_int<1, __int128_t{kMaxPathSegments} + 2> i; i < stack.len; ++i) {
                    range_int<1, __int128_t{kMaxPathSegments} + 1> src_slot;
                    range_int<0, kMaxPathSegments> dst_slot;
                    if (!src_slot.try_set(i.value()) ||
                        !dst_slot.try_set((i - range_constant<1>()).value()))
                        RUT_TRAP("RouteTrie backtracking path index exceeds capacity");
                    dst_slot.at(best_path) = stack[src_slot.index()].node;
                }
            }
        }
    };

    const auto pop_frame = [&] {
        range_int<1, __int128_t{kMaxPathSegments} + 2> count;
        if (!count.try_set(stack.len)) RUT_TRAP("RouteTrie backtracking stack is empty");
        stack.len = (count - range_constant<1>()).to<decltype(stack.len)>();
    };
    while (stack.len > 0) {
        range_int<1, __int128_t{kMaxPathSegments} + 2> stack_count;
        if (!stack_count.try_set(stack.len)) RUT_TRAP("RouteTrie stack exceeds path capacity");
        Frame& frame = stack[(stack_count - range_constant<1>()).index()];
        const auto& node = nodes[frame.node];
        if (!frame.entered) {
            frame.entered = true;
            frame.next_param = node.first_param;
            consider(pick_terminal(node, want_slot),
                     frame.depth,
                     frame.static_segments,
                     frame.static_mask);
            // A complete all-literal match has maximal depth and specificity.
            // No parameter sibling can improve it; captures are necessarily empty.
            if (best.route_idx != TrieNode::kInvalidRoute && best.depth == segment_count &&
                best.static_segments == best.depth)
                return best.route_idx;
            if (frame.depth >= segment_count) {
                pop_frame();
                continue;
            }
            // Visit the literal first, then parameter children in insertion
            // order, preserving the original tie-breaking traversal order.
            const u16 kLiteral = find_literal_child(frame.node, segs[frame.depth]);
            if (kLiteral != TrieNode::kInvalidNodeIdx) {
                u32 depth;
                u32 static_segments;
                depth = 0;
                static_segments = 0;
                if (!(range_int{frame.depth} + range_int<1, 2>{}).to(&depth) ||
                    !(range_int{frame.static_segments} + range_int<1, 2>{}).to(&static_segments))
                    return TrieNode::kInvalidRoute;
                range_int<1, 64> mask_depth;
                const u64 kMask =
                    frame.static_mask |
                    (mask_depth.try_set(depth)
                         ? bit_mask_at<unsigned long long>(range_constant<63>() - mask_depth)
                         : 0ull);
                [[maybe_unused]] const bool kOk = stack.push(Frame{
                    kLiteral, TrieNode::kInvalidNodeIdx, depth, static_segments, kMask, false});
                continue;
            }
        }
        bool descended = false;
        while (frame.next_param != TrieNode::kInvalidNodeIdx) {
            const u16 kChild = frame.next_param;
            frame.next_param = nodes[kChild].next_sibling;
            if ((nodes[kChild].method_mask & kEligibleMethods) == 0) continue;
            u32 depth;
            depth = 0;
            if (!(range_int{frame.depth} + range_int<1, 2>{}).to(&depth))
                return TrieNode::kInvalidRoute;
            [[maybe_unused]] const bool kOk = stack.push(Frame{kChild,
                                                               TrieNode::kInvalidNodeIdx,
                                                               depth,
                                                               frame.static_segments,
                                                               frame.static_mask,
                                                               false});
            descended = true;
            break;
        }
        if (!descended) pop_frame();
    }
    if (out_params && out_param_count && best.route_idx != TrieNode::kInvalidRoute &&
        best.static_segments != best.depth) {
        const u32 kCap = out_param_cap < kMaxRouteParams ? out_param_cap : kMaxRouteParams;
        range_int<0, __int128_t{kMaxRouteParams} + 1> captured;
        for (range_int<0, __int128_t{kMaxPathSegments} + 1> i; i < best.depth && captured < kCap;
             ++i) {
            range_int<0, kMaxPathSegments> seg_slot;
            if (!seg_slot.try_set(i.value()))
                RUT_TRAP("RouteTrie capture index exceeds path capacity");
            const Str kName = nodes[seg_slot.at(best_path)].segment;
            if (!is_param_segment(kName)) continue;
            const Str kValue = segs[seg_slot.index()];
            const Str name = kName.slice(1, kName.len.value());
            out_params[(captured++).index()] =
                RouteParam{name.ptr, name.len.value(), kValue.ptr, kValue.len.value()};
            *out_param_count = captured.to<decltype(out_param_cap)>();
        }
    }
    return best.route_idx;
}

}  // namespace rut
