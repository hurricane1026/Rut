#pragma once

#include "rut/common/types.h"
#include "rut/runtime/route_method.h"
#include "rut/runtime/route_params.h"

namespace rut {

// RouteTrie — segment-aware radix router for RouteConfig.
//
// Replaces the O(n) linear scan in RouteConfig::match() with a trie lookup
// that gives O(segments × fanout) match time. At 128 routes the trie is
// ~2.6× faster than the linear scan in hot-cache microbenchmarks (see
// bench/bench_route_trie.cc). Crossover is around 32 routes; below that,
// linear scan wins because tokenize() adds fixed per-lookup overhead that
// the flat byte-compare doesn't pay.
//
// Child lookup is a plain linear scan over the children array with full
// segment comparison. The benchmark also evaluated the common
// httprouter / matchit "parallel u8 first-byte index" optimization: it is
// within 1–3% of this simple layout at our segment-length distribution
// (3–6 byte segments, small fan-outs), which is inside run-to-run noise
// and well under the ~7–10% overhead of the translation-unit boundary
// production calls cross anyway. We take the simpler design — fewer
// bytes per node, less code to maintain — and leave the first-byte index
// as an optimization that can be re-added if workloads change (longer segments,
// larger fan-outs, or SIMD-ready eq).
//
// Semantics: segment-aware prefix match with longest-match-wins.
//   - Path is split on '/' into segments.
//   - Empty segments are dropped (so "/api//v1" == "/api/v1", "/api/" == "/api").
//   - Matching is case-sensitive (per RFC 3986).
//   - Route segments beginning with ':' match one request segment.
//     Callers may request captured (name, value) views for the matched route.
//   - A route attached at the root ("/") acts as a catch-all for any request.
//   - If multiple routes share a path, the first-inserted wins (build-order
//     determinism for duplicate keys; the trie is built incrementally via
//     add_* calls during RouteConfig construction, then treated as
//     read-only once the RouteConfig is published via RCU swap).
//
// Method dispatch: each terminal node holds a small per-method slot table so
// two routes with the same path but different HTTP methods both fit. Lookup
// prefers a method-specific slot and falls back to the "any" slot. (This is
// a semantic refinement over the old linear scan's first-match-wins across
// method boundaries; see commit message for details.)

// ---------------------------------------------------------------------------
// Method slot encoding
// ---------------------------------------------------------------------------
// method_slot() packs route-method keys into a dense
// [0..kMethodSlots) index for use as an array subscript. Slot 0 =
// "any"; slots 1..9 are the full HTTP methods, so POST/PUT/PATCH no
// longer collide. Legacy hand-built configs that still pass first
// chars ('G', 'P', etc.) are normalized by route_method_slot(); legacy
// 'P' maps to POST only.
static constexpr u32 kMethodSlots = kRouteMethodSlots;
static constexpr u32 kMethodSlotInvalid = kRouteMethodSlotInvalid;
inline u32 method_slot(u8 method_key_or_legacy_char) {
    return route_method_slot(method_key_or_legacy_char);
}
inline u32 method_key_slot(u8 method_key) {
    return route_method_slot_from_key(method_key);
}

// ---------------------------------------------------------------------------
// TrieNode
// ---------------------------------------------------------------------------
// Nodes live in a flat `RouteTrie::nodes` pool and reference each other via
// u16 indices (not pointers) so the whole trie is a single contiguous region
// safe to atomically swap under RCU.
//
// The root node (index 0) has an empty `segment`; every other node's
// `segment` is the non-empty text of the path segment leading into it.

struct TrieNode {
    // Edge label: the path segment that leads INTO this node. Non-owning,
    // points into the original RouteEntry::path buffer on RouteConfig.
    Str segment{};

    // Per-method route index at this terminal. kInvalidRoute means "this
    // node is not terminal for that method". Slot 0 is "any"; other slots
    // are per-method (see method_slot()).
    static constexpr u16 kInvalidRoute = 0xffffu;
    // "No child / no sibling" sentinel for flat node-pool links. Numerically
    // equal to kInvalidRoute (both are 0xffffu — u16's max value used
    // as a "missing" sentinel) but kept as a distinct constant so
    // call sites read clearly.
    static constexpr u16 kInvalidNodeIdx = 0xffffu;
    u16 route_idx_by_method[kMethodSlots] = {kInvalidRoute,
                                             kInvalidRoute,
                                             kInvalidRoute,
                                             kInvalidRoute,
                                             kInvalidRoute,
                                             kInvalidRoute,
                                             kInvalidRoute,
                                             kInvalidRoute,
                                             kInvalidRoute,
                                             kInvalidRoute};

    // Constant-size flat index linked lists into RouteTrie::nodes, decoupling
    // TrieNode size from RouteConfig::kMaxRoutes. Parameter children (`:param`)
    // and literal children live in separate insertion-ordered chains linked
    // through `next_sibling` (each node is either a parameter or a literal).
    u16 first_param = kInvalidNodeIdx;
    u16 first_literal = kInvalidNodeIdx;
    u16 next_sibling = kInvalidNodeIdx;
    // Bitmask of method slots reachable in this node's subtree (bit 0 = ANY).
    u16 method_mask = 0;

    [[nodiscard]] bool has_children() const {
        return first_param != kInvalidNodeIdx || first_literal != kInvalidNodeIdx;
    }
};

// Keep TrieNode O(1) and decoupled from RouteConfig::kMaxRoutes.
static_assert(sizeof(void*) != 8 || sizeof(TrieNode) <= 48,
              "TrieNode must remain O(1) and decoupled from kMaxRoutes");

// ---------------------------------------------------------------------------
// RouteTrie
// ---------------------------------------------------------------------------
// Owns the node pool. Built incrementally via insert() calls (RouteConfig
// drives these from its add_* methods). Once the enclosing RouteConfig is
// published, treat the trie as read-only — RCU-friendly.

class RouteTrie {
public:
    // Sized for 1024 multi-segment routes while keeping the inline RouteTrie
    // footprint compact: 8192 × 48 B/node ≈ 384 KiB (down from ~1.2 MiB with
    // the old inline children[128] array). Fits comfortably in u16 node indices
    // below TrieNode::kInvalidNodeIdx (0xffffu).
    static constexpr u64 kMaxNodes = 8192;
    static_assert(kMaxNodes < TrieNode::kInvalidNodeIdx,
                  "RouteTrie::kMaxNodes must stay below u16 kInvalidNodeIdx sentinel");
    // Sized so any legal request URI or registered route fits without
    // truncation. RouteEntry::kMaxPathLen is 128 bytes, which at a
    // minimum per-segment cost of 2 bytes ('/' + one content byte)
    // gives 64 segments worst case; ConnectionBase::kMaxReqPathLen is
    // 64 bytes (→ 32 segments). Pick the larger to cover route
    // admission. Codex flagged #41 P2 where a 16-cap rejected valid
    // 17-segment route configs.
    static constexpr u32 kMaxPathSegments = 64;

    RouteTrie() { clear(); }

    // Wipe and re-seed with the root node.
    void clear();

    // Insert a route. `path` must be a RouteEntry::path view (persistent
    // across the trie's lifetime — we store non-owning segment views into it).
    // `method_char` is a route method key (or a legacy first-char
    // method byte accepted by method_slot()).
    // `route_idx` is the position in RouteConfig::routes.
    //
    // Returns false if the trie is out of node-pool capacity or a node is
    // out of child-slots — callers should treat either as a build-time
    // "route table too complex" failure and refuse the config.
    bool insert(Str path, u8 method_char, u16 route_idx);

    // Look up `path` and return the route index of the longest-matching
    // terminal whose method slot is compatible with `method_char`. Returns
    // TrieNode::kInvalidRoute if nothing matches.
    u16 match(Str path, u8 method_char) const;

    // Same as match(), but `method_key` must already be a canonical
    // route method key. Used by RouteConfig's production hot path so
    // legacy first-char normalization stays out of request dispatch.
    u16 match_key(Str path, u8 method_key) const;

    // Same as match_key(), but also materializes route params from the
    // winning dynamic route into caller-owned storage. `out_param_count`
    // is set to 0 on miss and to the number copied on hit.
    u16 match_key(Str path,
                  u8 method_key,
                  RouteParam* out_params,
                  u32* out_param_count,
                  u32 out_param_cap) const;

    // Introspection helpers (for tests / bench).
    u32 node_count() const { return nodes.len; }

private:
    FixedVec<TrieNode, kMaxNodes> nodes;
    // Build-time method eligibility; bit zero means ANY. Published with nodes.
    u16 method_mask_ = 0;
    // True only when a node offers competing parameter/literal alternatives.
    bool needs_backtracking_ = false;

    // Split `path` into segments according to the normalization policy.
    //   - Drop empty segments ("/api//v1" → ["api", "v1"], "/" → []).
    //   - A trailing '/' produces an empty final segment that is then
    //     dropped — so "/api/" and "/api" both yield ["api"].
    //   - Match case-sensitively; preserve bytes verbatim (no tolower).
    //
    // Query and fragment stripping (the '?' / '#' bytes) is the
    // caller's concern, not tokenize's. RouteConfig::add_* rejects
    // route paths containing those bytes before we ever see them;
    // match() shortens the incoming request path above the first '?'
    // or '#' before calling tokenize. Keeping tokenize pure means
    // the insert-vs-match round-trip always agrees on what counts
    // as a segment.
    //
    // Lookup keeps the retained prefix when storage fills. Registration
    // treats the same condition as an error, indicated by kMaxPathSegments + 1.
    enum class SegmentLimit : u8 { Reject, KeepPrefix };
    [[nodiscard]] static u32 tokenize_segments(Str path,
                                               FixedVec<Str, kMaxPathSegments>& out,
                                               SegmentLimit limit);

    // Linear-scan literal child lookup walking `first_literal` via `next_sibling`.
    // Returns the child's node-pool index, or TrieNode::kInvalidNodeIdx if none.
    [[nodiscard]] u16 find_literal_child(u16 parent, Str segment) const;

    // Linear-scan child lookup in either the parameter or literal sibling list.
    // On miss, writes the tail node index (or kInvalidNodeIdx if list is empty)
    // to `*out_tail` so insert() can append in insertion order in O(1).
    [[nodiscard]] u16 find_child_with_tail(u16 parent,
                                           Str segment,
                                           bool is_param,
                                           u16* out_tail) const;

    static bool is_param_segment(Str segment);
};

}  // namespace rut
