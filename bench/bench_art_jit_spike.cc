// Bench JIT-specialized ART vs scalar ART, going through both the
// direct JIT function pointer and the productized RouteConfig::match
// dispatch. The earlier ByteRadix comparison column was retired in
// PR #50 round 5 alongside ByteRadix itself.
//
// Procedure:
//   1. Build a saas-shaped ART trie
//   2. JIT-specialize match() for the trie
//   3. Verify all probes return the same answer between scalar ART
//      and JIT (correctness gate — halt before bench on mismatch)
//   4. Bench: scalar ART, direct-JIT-call, RouteConfig::match-via-JIT
//
// Decision gate (Phase 1 plan): JIT closes -25% saas tax to ≤5%.
// Productized JIT (Phase 2 round 2): ~2.2× faster than scalar ART
// even with method handling + canonicalization in IR.

#include "rut/common/checked_index_range.h"
#include "rut/jit/art_jit_codegen.h"
#include "rut/jit/jit_engine.h"
#include "rut/runtime/route_art.h"
#include "rut/runtime/route_canon.h"
#include "rut/runtime/route_table.h"
#include "safecpp/checked_index_range.h"
#include <chrono>
#include <cstdio>
#include <cstring>

using namespace rut;

namespace {

// SaaS-like routes (subset that fits in a quick spike). Real saas
// has 80+ routes; this 32 is plenty to exercise the descent shape
// (root upgrade to Node16, multi-byte edges, mixed depth).
static constexpr Str kRoutes[] = {
    lit_str("/api/v1/users"),
    lit_str("/api/v1/orders"),
    lit_str("/api/v1/products"),
    lit_str("/api/v1/sessions"),
    lit_str("/api/v1/events"),
    lit_str("/api/v1/teams"),
    lit_str("/api/v1/projects"),
    lit_str("/api/v1/messages"),
    lit_str("/api/v1/channels"),
    lit_str("/api/v2/users"),
    lit_str("/api/v2/orders"),
    lit_str("/admin"),
    lit_str("/admin/users"),
    lit_str("/admin/audit"),
    lit_str("/admin/billing"),
    lit_str("/oauth/token"),
    lit_str("/oauth/authorize"),
    lit_str("/oauth/jwks"),
    lit_str("/webhooks/stripe"),
    lit_str("/webhooks/github"),
    lit_str("/webhooks/slack"),
    lit_str("/health"),
    lit_str("/healthz"),
    lit_str("/metrics"),
    lit_str("/_status"),
    lit_str("/_ready"),
    lit_str("/_live"),
    lit_str("/internal/debug"),
    lit_str("/internal/profile"),
    lit_str("/v1"),
    lit_str("/v2"),
    lit_str("/static/css/main.css"),
};
constexpr u32 kRouteCount = sizeof(kRoutes) / sizeof(kRoutes[0]);
constexpr u32 kIters = 5'000'000;
constexpr auto kWarmup = checked_index_range<50'000>::constant<50'000>();
constexpr auto kMeasured = checked_index_range<kIters>::constant<kIters>();

template <size_t N>
double bench_scalar_art(const ArtTrie& art, const Str (&probes)[N]) {
    volatile u16 sink = 0;
    for (const auto i : kWarmup) {
        const Str p = bounded_remainder<N>(i.to_u64()).at(probes);
        sink ^= art.match(p, 0);
    }
    auto start = std::chrono::high_resolution_clock::now();
    for (const auto i : kMeasured) {
        const Str p = bounded_remainder<N>(i.to_u64()).at(probes);
        sink ^= art.match(p, 0);
    }
    auto end = std::chrono::high_resolution_clock::now();
    [[maybe_unused]] const auto result = sink;
    return std::chrono::duration<double, std::nano>(end - start).count() / kIters;
}

template <size_t N>
double bench_jit_direct(jit::ArtJitMatchFn fn, const Str (&canon_probes)[N]) {
    // PR #50 round 6: JIT'd fn now expects pre-canonicalized input.
    // Bench pre-canonicalizes outside the timed loop so the
    // measurement reflects pure descent cost.
    volatile u16 sink = 0;
    for (const auto i : kWarmup) {
        const Str& p = bounded_remainder<N>(i.to_u64()).at(canon_probes);
        sink ^= fn(p.ptr, p.len.value(), 0);
    }
    auto start = std::chrono::high_resolution_clock::now();
    for (const auto i : kMeasured) {
        const Str& p = bounded_remainder<N>(i.to_u64()).at(canon_probes);
        sink ^= fn(p.ptr, p.len.value(), 0);
    }
    auto end = std::chrono::high_resolution_clock::now();
    [[maybe_unused]] const auto result = sink;
    return std::chrono::duration<double, std::nano>(end - start).count() / kIters;
}

template <size_t N>
double bench_jit_via_cfg(const RouteConfig& cfg, const Str (&probes)[N]) {
    volatile u16 sink = 0;
    for (const auto i : kWarmup) {
        const Str p = bounded_remainder<N>(i.to_u64()).at(probes);
        const RouteEntry* r = cfg.match(reinterpret_cast<const u8*>(p.ptr), p.len.value(), 0);
        sink ^= reinterpret_cast<uintptr_t>(r);
    }
    auto start = std::chrono::high_resolution_clock::now();
    for (const auto i : kMeasured) {
        const Str p = bounded_remainder<N>(i.to_u64()).at(probes);
        const RouteEntry* r = cfg.match(reinterpret_cast<const u8*>(p.ptr), p.len.value(), 0);
        sink ^= reinterpret_cast<uintptr_t>(r);
    }
    auto end = std::chrono::high_resolution_clock::now();
    [[maybe_unused]] const auto result = sink;
    return std::chrono::duration<double, std::nano>(end - start).count() / kIters;
}

// PR #50 round 7 (path A): bench the production hot path. With the HTTP
// parser populating path_canon as a free byproduct of URI scanning, the
// dispatch site calls cfg.match_canonical directly with a pre-canon'd
// view (no canon scan, no strlen). The pre-canonicalization mirrors
// what the parser does once per request — outside the timed loop.
template <size_t N>
double bench_jit_via_cfg_canonical(const RouteConfig& cfg, const Str (&canon_probes)[N]) {
    volatile u16 sink = 0;
    for (const auto i : kWarmup) {
        const RouteEntry* r =
            cfg.match_canonical(bounded_remainder<N>(i.to_u64()).at(canon_probes), 0);
        sink ^= reinterpret_cast<uintptr_t>(r);
    }
    auto start = std::chrono::high_resolution_clock::now();
    for (const auto i : kMeasured) {
        const RouteEntry* r =
            cfg.match_canonical(bounded_remainder<N>(i.to_u64()).at(canon_probes), 0);
        sink ^= reinterpret_cast<uintptr_t>(r);
    }
    auto end = std::chrono::high_resolution_clock::now();
    [[maybe_unused]] const auto result = sink;
    return std::chrono::duration<double, std::nano>(end - start).count() / kIters;
}

// Parity check: ArtTrie::match (canonicalizing wrapper) vs JIT'd
// fn called with pre-canonicalized input. Both consume the same
// raw probe; the test harness does the canonicalization for the
// JIT direct-call path the same way RouteConfig::match does.
bool verify_parity(const ArtTrie& art, jit::ArtJitMatchFn jit_fn, const Str* probes, u32 nprobes) {
    static const u8 kMethods[] = {kRouteMethodAny,
                                  kRouteMethodGet,
                                  kRouteMethodPost,
                                  kRouteMethodPut,
                                  kRouteMethodDelete,
                                  kRouteMethodPatch,
                                  kRouteMethodHead,
                                  kRouteMethodOptions,
                                  kRouteMethodConnect,
                                  kRouteMethodTrace};
    bool ok = true;
    auto check = [&](Str raw) {
        const bool reject = raw.empty() || raw.ptr[0] != '/';
        const Str canon = reject ? Str{nullptr, 0} : canonicalize_request(raw);
        for (u8 m : kMethods) {
            const u16 art_result = art.match(raw, m);
            const u16 jit_result =
                reject ? TrieNode::kInvalidRoute : jit_fn(canon.ptr, canon.len.value(), m);
            if (art_result != jit_result) {
                std::printf("PARITY FAIL on '%s' method=%u: ART=%u, JIT=%u\n",
                            raw.ptr,
                            m,
                            art_result,
                            jit_result);
                ok = false;
            }
        }
    };
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < nprobes; ++i) check(probes[i.index()]);
    static constexpr Str kExtraProbes[] = {
        lit_str("/admin/anything"),
        lit_str("/api/v1/users/me"),
        lit_str("/notregistered"),
        lit_str("/api/v1/users?q=1"),
        lit_str("/admin#frag"),
        lit_str("/admin/"),
        lit_str(""),
        lit_str("*"),
    };
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i;
         i < sizeof(kExtraProbes) / sizeof(kExtraProbes[0]);
         ++i) {
        check(kExtraProbes[i.index()]);
    }
    return ok;
}

}  // namespace

int main() {
    ArtTrie art;
    static_assert(kRouteCount <= UINT16_MAX);
    for (::safecpp::range_int<0, __int128_t{kRouteCount} + 1> i; i < kRouteCount; ++i) {
        const Str p = kRoutes[i.index()];
        art.insert(p, 0, i.to<::safecpp::u16>());
    }
    std::printf("Built ART: %u nodes (n4=%u n16=%u n48=%u n256=%u)\n",
                art.node_count(),
                art.n4_count(),
                art.n16_count(),
                art.n48_count(),
                art.n256_count());

    jit::JitEngine engine;
    if (!engine.init()) {
        std::printf("FAIL: JitEngine::init failed\n");
        return 1;
    }

    auto t0 = std::chrono::high_resolution_clock::now();
    jit::ArtJitMatchFn jit_fn = jit::art_jit_specialize(engine, art, "art_match_phase2");
    auto t1 = std::chrono::high_resolution_clock::now();
    if (!jit_fn) {
        std::printf("FAIL: art_jit_specialize returned null\n");
        engine.shutdown();
        return 1;
    }
    std::printf("JIT codegen + compile: %.2f ms\n",
                std::chrono::duration<double, std::milli>(t1 - t0).count());

    if (!verify_parity(art, jit_fn, kRoutes, kRouteCount)) {
        std::printf("FAIL: parity check failed; aborting bench\n");
        engine.shutdown();
        return 1;
    }
    std::printf("Parity: OK across exact-match + prefix + miss + edge cases (8 methods each)\n");

    // Build a RouteConfig with the JIT'd fn installed.
    RouteConfig cfg;
    // Default kind is ArtJit, no need to call use_art()
    for (::safecpp::range_int<0, __int128_t{kRouteCount} + 1> i; i < kRouteCount; ++i) {
        if (!cfg.add_static(kRoutes[i.index()].ptr, 0, 200)) {
            std::printf("FAIL: add_static refused for %s\n", kRoutes[i.index()].ptr);
            engine.shutdown();
            return 1;
        }
    }
    cfg.install_art_jit_fn(jit_fn);

    // Pre-canonicalize once for the direct-JIT bench. Mirrors what
    // RouteConfig::match does once at dispatch entry — measures pure
    // descent cost, not canon scan cost.
    Str canon_probes[kRouteCount];
    for (::safecpp::range_int<0, __int128_t{kRouteCount} + 1> i; i < kRouteCount; ++i) {
        const Str raw = kRoutes[i.index()];
        canon_probes[i.index()] = canonicalize_request(raw);
    }

    const double t_scalar = bench_scalar_art(art, kRoutes);
    const double t_jit_direct = bench_jit_direct(jit_fn, canon_probes);
    const double t_jit_cfg = bench_jit_via_cfg(cfg, kRoutes);
    const double t_jit_cfg_canon = bench_jit_via_cfg_canonical(cfg, canon_probes);

    std::printf("\n=== Latency (ns/match, lower is better) ===\n");
    std::printf("  scalar ART  (ArtTrie::match)         : %7.2f ns\n", t_scalar);
    std::printf("  JIT ART     (direct fn ptr)          : %7.2f ns\n", t_jit_direct);
    std::printf("  JIT ART     (cfg.match, raw input)   : %7.2f ns\n", t_jit_cfg);
    std::printf("  JIT ART     (cfg.match_canonical)    : %7.2f ns  <- prod hot path\n",
                t_jit_cfg_canon);
    std::printf("\n=== JIT speedup vs scalar ART ===\n");
    std::printf("  direct call         : %.2fx\n", t_scalar / t_jit_direct);
    std::printf("  via cfg (raw)       : %.2fx\n", t_scalar / t_jit_cfg);
    std::printf("  via cfg (canonical) : %.2fx\n", t_scalar / t_jit_cfg_canon);

    engine.shutdown();
    return 0;
}
