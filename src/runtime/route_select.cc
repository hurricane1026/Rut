// 2-way decision helpers for Phase 2 dispatch — see route_select.h
// for the public contract. The earlier multi-dispatch RouteAnalysis +
// pick_dispatch tree was retired in PR #50 round 5.

#include "rut/runtime/route_select.h"

#include "rut/runtime/route_canon.h"

namespace rut {

namespace {

// True iff `a` is a strict byte-prefix of `b` (a.len < b.len, and
// the first a.len bytes are equal).
bool is_strict_byte_prefix(Str a, Str b) {
    if (a.len.value() >= b.len.value()) return false;
    for (i64 i = 0; i < a.len.value(); i++) {
        if (a.ptr[i] != b.ptr[i]) return false;
    }
    return true;
}

// Given that `a` is a strict byte-prefix of `b` after route-path
// canonicalization, returns true iff the next byte in `b`
// (immediately past the shared prefix) is not '/'. That's the
// "segment-boundary-sensitive overlap" case — /api vs /apix, where
// byte-prefix and segment-prefix matching would diverge for in-
// between requests like /apij.
//
// Exception: the root "/" catchall canonicalizes to the empty
// string. Any sibling path is a new segment under root, so it is not
// boundary-sensitive.
bool boundary_sensitive_after_prefix(Str shorter, Str longer) {
    range_int<1, INT64_MAX> boundary;
    if (!boundary.try_set(shorter.len.value())) return false;
    return longer.ptr[boundary.index()] != '/';
}

}  // namespace

bool path_has_param_segment(Str path) {
    bool at_segment_start = true;
    for (i64 i = 0; i < path.len.value(); i++) {
        const char c = path.ptr[i];
        if (c == '/') {
            at_segment_start = true;
            continue;
        }
        if (at_segment_start && c == ':') return true;
        at_segment_start = false;
    }
    return false;
}

[[nodiscard]] bool has_boundary_sensitive_overlap(const Str* paths, i64 n) {
    for (i64 i = 0; i < n; i++) {
        for (i64 j = 0; j < n; j++) {
            if (j <= i) continue;
            const Str a = finalize_path_canonical(paths[i].ptr, paths[i].len.value());
            const Str b = finalize_path_canonical(paths[j].ptr, paths[j].len.value());
            Str shorter;
            Str longer;
            if (is_strict_byte_prefix(a, b)) {
                shorter = a;
                longer = b;
            } else if (is_strict_byte_prefix(b, a)) {
                shorter = b;
                longer = a;
            } else {
                continue;
            }
            if (boundary_sensitive_after_prefix(shorter, longer)) return true;
        }
    }
    return false;
}

[[nodiscard]] bool needs_segment_aware(const Str* paths, i64 n) {
    for (i64 i = 0; i < n; i++) {
        if (path_has_param_segment(paths[i])) return true;
    }
    // Both scalar ART and specialized ART enforce segment boundaries.
    // Literal prefix collisions no longer require parameter-aware dispatch.
    return false;
}

}  // namespace rut
