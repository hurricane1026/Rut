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

u16 RouteTrie::find_child(u16 parent, Str segment, u32 first_child) const {
    if (segment.len.value() == 0) return TrieNode::kInvalidNodeIdx;
    const auto& p = nodes[parent];
    // Linear scan with full segment compare. Str::eq short-circuits on
    // length mismatch (usually the common case for heterogeneous
    // siblings) and then on first-byte mismatch if lengths coincide,
    // giving the same "first-byte fast path" as a separate u8 index —
    // but without the extra array and extra branch. Bench data confirms
    // this is faster than the httprouter-style parallel index for our
    // segment-length distribution.
    range_int<0, __int128_t{TrieNode::kMaxChildren} + 1> i;
    if (!i.try_set(first_child)) return TrieNode::kInvalidNodeIdx;
    for (; i < p.children.len; ++i) {
        range_int<0, TrieNode::kMaxChildren> child_slot;
        if (!child_slot.try_set(i.value())) break;
        const u16 child_idx = child_slot.at(p.children.data);
        if (nodes[child_idx].segment.eq(segment)) return child_idx;
    }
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
    // fully undo everything we've done so far. Per-iteration
    // pre-flights aren't sufficient on their own: a deep route that
    // creates k-1 nodes successfully and then fails at segment k was
    // still leaving k-1 ghost nodes (and the children-array pushes
    // that pointed at them) in place, consuming capacity until the
    // pool filled up and legitimate later routes got rejected. Codex
    // P1 on #41.
    const u32 saved_nodes_len = nodes.len;
    // Parents whose children list grew during this insert, one entry
    // per appended child. Rollback pops each parent's children list
    // in reverse order so they return to their pre-insert length.
    FixedVec<u16, kMaxPathSegments> pushed_parents{};

    auto rollback = [&]() {
        constexpr auto one = range_constant<1>();
        range_int<0, __int128_t{kMaxPathSegments} + 1> remaining;
        if (!remaining.try_set(pushed_parents.len)) RUT_TRAP("Invalid route rollback parent count");
        while (remaining != 0) {
            const auto slot = remaining.max(one) - one;
            remaining = slot;
            auto& children = nodes[pushed_parents[slot.index()]].children;
            range_int<1, __int128_t{TrieNode::kMaxChildren} + 1> count;
            if (!count.try_set(children.len)) RUT_TRAP("Invalid route rollback child count");
            children.len = (count - one).to<decltype(children.len)>();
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
        u16 child = find_child(cur, segs[seg_slot.index()]);
        if (child == TrieNode::kInvalidNodeIdx) {
            // Capacity pre-flight — no mutation if either cap would
            // be exceeded. This avoids the usual "push succeeded,
            // dangling node left behind" leak on a same-iteration
            // failure.
            if (nodes.len >= kMaxNodes || nodes[cur].children.full()) {
                rollback();
                return false;
            }
            TrieNode nn{};
            nn.segment = segs[seg_slot.index()];
            if (!nodes.push(nn)) {
                rollback();
                return false;
            }
            constexpr auto kOne = range_constant<1>();
            if (!(range_int{nodes.len} - kOne).to(&child)) {
                rollback();
                return false;
            }
            if (!nodes[cur].children.push(child)) {
                // Pre-flight above rules this out, but if a future
                // FixedVec invariant change makes it reachable, fall
                // into the full rollback so the pool stays clean.
                rollback();
                return false;
            }
            if (!pushed_parents.push(cur)) {
                // Unreachable: pushed_parents has the same cap as
                // segs (kMaxPathSegments) and we push at most one
                // entry per iteration. Roll back defensively anyway.
                rollback();
                return false;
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
    // Publish the parameter partition only after all fallible work succeeds.
    // Until here every new child was merely appended, so rollback remains
    // a simple pop and cannot corrupt an existing parameter prefix.
    for (range_int<0, __int128_t{kMaxPathSegments} + 1> i; i < pushed_parents.len; ++i) {
        range_int<0, kMaxPathSegments> parent_slot;
        if (!parent_slot.try_set(i.value()))
            RUT_TRAP("RouteTrie recorded parent index exceeds capacity");
        auto& parent = nodes[pushed_parents[parent_slot.index()]];
        // This parent recorded a successful append before publication.
        range_int<1, __int128_t{TrieNode::kMaxChildren} + 1> child_count;
        if (!child_count.try_set(parent.children.len))
            RUT_TRAP("RouteTrie recorded an empty child list after append");
        range_int<0, TrieNode::kMaxChildren> kLast;
        if (!kLast.try_set((child_count - range_constant<1>()).value()))
            RUT_TRAP("RouteTrie child slot exceeds capacity");
        const u16 kChild = kLast.at(parent.children.data);
        if (is_param_segment(nodes[kChild].segment)) {
            range_int<0, TrieNode::kMaxChildren> destination = kLast;
            while (destination > parent.children.param_count) {
                range_int<0, TrieNode::kMaxChildren> source;
                if (!source.try_set((destination - range_constant<1>()).value()))
                    RUT_TRAP("RouteTrie child shift underflow");
                destination.at(parent.children.data) = source.at(parent.children.data);
                destination = source;
            }
            range_int<0, TrieNode::kMaxChildren> partition;
            if (!partition.try_set(parent.children.param_count))
                RUT_TRAP("RouteTrie parameter partition exceeds child capacity");
            partition.at(parent.children.data) = kChild;
            parent.children.param_count =
                (partition + range_constant<1>()).to<decltype(parent.children.param_count)>();
        }
        needs_backtracking_ |= parent.children.param_count != 0 && parent.children.len > 1;
    }
    for (range_int<0, __int128_t{kMaxPathSegments} + 2> i; i < visited.len; ++i) {
        range_int<0, __int128_t{kMaxPathSegments} + 1> visited_slot;
        if (!visited_slot.try_set(i.value()))
            RUT_TRAP("RouteTrie visited index exceeds path capacity");
        nodes[visited[visited_slot.index()]].children.method_mask |= method_bit;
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
            if (node.children.empty()) break;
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
            const u16 kChild =
                node.children.len == 1 ? node.children[0] : find_child(current, kValue);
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
        u16 node;
        u32 depth;
        u32 next_child;
        u32 static_segments;
        u64 static_mask;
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
        if (frame.next_child == 0) {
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
            frame.next_child = 1;
            const u16 kLiteral =
                find_child(frame.node, segs[frame.depth], node.children.param_count);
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
                [[maybe_unused]] const bool kOk =
                    stack.push(Frame{kLiteral, depth, 0, static_segments, kMask});
                continue;
            }
        }
        bool descended = false;
        while (frame.next_child <= node.children.param_count) {
            range_int<1, __int128_t{TrieNode::kMaxChildren} + 1> child_slot;
            if (!child_slot.try_set(frame.next_child)) return TrieNode::kInvalidRoute;
            frame.next_child = (child_slot + range_constant<1>()).to<decltype(frame.next_child)>();
            range_int<0, TrieNode::kMaxChildren> child_index;
            if (!child_index.try_set((child_slot - range_constant<1>()).value()))
                return TrieNode::kInvalidRoute;
            const u16 kChild = child_index.at(node.children.data);
            if ((nodes[kChild].children.method_mask & kEligibleMethods) == 0) continue;
            u32 depth;
            depth = 0;
            if (!(range_int{frame.depth} + range_int<1, 2>{}).to(&depth))
                return TrieNode::kInvalidRoute;
            [[maybe_unused]] const bool kOk =
                stack.push(Frame{kChild, depth, 0, frame.static_segments, frame.static_mask});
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
