// Canonical segment-prefix dispatch only. Input is emitted by run_matrix.py.
#include "rut/common/checked_arithmetic.h"
#include "rut/jit/art_jit_codegen.h"
#include "rut/jit/jit_engine.h"
#include "rut/runtime/route_art.h"
#include "rut/runtime/route_select.h"
#include "rut/runtime/route_trie.h"
#include "safecpp/checked_index_range.h"

#include <ctype.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
using namespace rut;
namespace {
struct Entry {
    char path[512];
    u32 len;
    unsigned method;
    unsigned expected;
};
Entry routes[128], probes[2048];
unsigned order[128], trace[1024];
unsigned count;
bool dynamic_paths;
RouteTrie trie;
ArtTrie art(ArtMatchMode::SegmentPrefix);
jit::ArtJitMatchFn compiled;
bool monotonic_now_ns(u64* result) {
    timespec now{};
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) return false;
    u64 seconds;
    return now.tv_nsec >= 0 && !mul_overflow(now.tv_sec, 1'000'000'000u, &seconds) &&
           !add_overflow(seconds, now.tv_nsec, result);
}
bool pattern(const Entry& r, const Entry& p) {
    if (r.len > sizeof(r.path) || p.len > sizeof(p.path)) return false;
    if (!dynamic_paths)
        return p.len >= r.len && (!r.len || !memcmp(r.path, p.path, r.len)) &&
               (p.len == r.len || !r.len || p.path[r.len] == '/');
    range_int<0, sizeof(Entry::path) + 1> a, b;
    while (a < r.len) {
        if (b >= p.len) return false;
        auto ae = a, be = b;
        while (ae < r.len && r.path[ae.index()] != '/') ++ae;
        while (be < p.len && p.path[be.index()] != '/') ++be;
        if (r.path[a.index()] != ':') {
            size_t route_length = 0;
            size_t probe_length = 0;
            if (sub_overflow(ae.value(), a.value(), &route_length) ||
                sub_overflow(be.value(), b.value(), &probe_length) ||
                route_length != probe_length ||
                memcmp(r.path + a.index(), p.path + b.index(), route_length))
                return false;
        }
        a = ae;
        b = be;
        if (ae < r.len) ++a;
        if (be < p.len) ++b;
    }
    return true;
}

__attribute__((noinline)) u16 linear(const Entry& p) {
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> j; j < count; ++j) {
        unsigned i = order[j.index()];
        const auto& r = routes[i];
        if ((!r.method || r.method == p.method) && pattern(r, p)) return i;
    }
    return 65535;
}
__attribute__((noinline)) u16 scalar(const Entry& p) {
    return art.match_canonical_key({p.path, p.len}, p.method);
}
__attribute__((noinline)) u16 segment(const Entry& p) {
    return trie.match_key({p.path, p.len}, p.method);
}
__attribute__((noinline)) u16 jit_match(const Entry& p) {
    return compiled(p.path, p.len, p.method);
}
using Fn = u16 (*)(const Entry&);
bool read_unsigned(unsigned* out) {
    int digit;
    do {
        digit = getchar();
    } while (digit != EOF && isspace(digit));
    if (digit < '0' || digit > '9') return false;
    unsigned value = 0;
    do {
        unsigned part = 0;
        if (sub_overflow(digit, '0', &part) || mul_overflow(value, 10u, &value) ||
            !try_add_to(&value, part))
            return false;
        digit = getchar();
    } while (digit >= '0' && digit <= '9');
    if (digit != EOF && !isspace(digit)) return false;
    *out = value;
    return true;
}
bool read_entry(Entry& e) {
    if (!read_unsigned(&e.method) || e.method > UINT8_MAX || !read_unsigned(&e.expected) ||
        e.expected > UINT16_MAX || scanf("%511s", e.path) != 1)
        return false;
    if (!strcmp(e.path, "~")) e.path[0] = 0;
    return !add_overflow(strlen(e.path), 0, &e.len);
}

template <typename Phase>
bool sample(Fn fn, Phase phase, unsigned iterations, u64* checksum) {
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < iterations; ++i) {
        const auto sample = bounded_remainder<1024>(i.to<unsigned>()) + phase;
        const unsigned index = bounded_remainder<1024>(sample.to_u64()).at(trace);
        if (!try_add_to(checksum, fn(probes[index]))) return false;
    }
    return true;
}
}  // namespace
int main(int argc, char**) {
    char profile[80], name[80];
    unsigned np, nt, params, serial = 0;
    puts("profile,routes,trace,candidate,repeat,ns_per_lookup,checksum");
    while (scanf("%79s", profile) == 1) {
        if (!read_unsigned(&count) || !read_unsigned(&np) || !read_unsigned(&nt) ||
            !read_unsigned(&params) || count > 128 || np > 2048)
            return 2;
        art.clear();
        trie.clear();
        dynamic_paths = params;
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < count; ++i) {
            if (!read_entry(routes[i.index()])) return 2;
            if (!trie.insert({routes[i.index()].path, routes[i.index()].len},
                             routes[i.index()].method,
                             i.to<unsigned>()))
                return 3;
            if (!params && !art.insert({routes[i.index()].path, routes[i.index()].len},
                                       routes[i.index()].method,
                                       i.to<unsigned>()))
                return 4;
        }
        Str paths[128];
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < count; ++i)
            paths[i.index()] = {routes[i.index()].path, routes[i.index()].len};
        fprintf(stderr,
                "SELECT %s %u %s\n",
                profile,
                count,
                needs_segment_aware(paths, count) ? "segment_trie" : "jit_art");
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < count; ++i)
            if (!read_unsigned(order + i.to<unsigned>()) || order[i.index()] >= count) return 2;
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < np; ++i)
            if (!read_entry(probes[i.index()])) return 2;
        jit::JitEngine engine;
        if (!params) {
            if (!engine.init()) return 5;
            snprintf(name, sizeof(name), "matrix_%u", serial);
            if (!try_add_to(&serial, 1u)) return 6;
            compiled = jit::art_jit_specialize(engine, art, name);
            if (!compiled) return 6;
        }
        Fn fns[] = {linear, segment, scalar, jit_match};
        const char* names[] = {"linear", "segment_trie", "scalar_art", "jit_art"};
        unsigned nf = params ? 2 : 4;
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> p; p < np; ++p)
            for (::safecpp::range_int<0, UINT32_MAX + 1LL> f; f < nf; ++f) {
                auto actual = fns[f.index()](probes[p.index()]);
                if (actual != probes[p.index()].expected) {
                    fprintf(stderr,
                            "FAIL %s %u %s probe=%u %s expected=%u actual=%u\n",
                            profile,
                            count,
                            names[f.index()],
                            p.to<unsigned>(),
                            probes[p.index()].path,
                            probes[p.index()].expected,
                            actual);
                    if (!params) engine.shutdown();
                    return 7;
                }
            }
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> t; t < nt; ++t) {
            if (scanf("%79s", name) != 1) return 2;
            for (auto& index : trace)
                if (!read_unsigned(&index) || index >= np) return 2;
            for (::safecpp::range_int<0, UINT32_MAX + 1LL> rep; rep < (argc > 1 ? 0u : 8u); ++rep) {
                range_int<0, 8> phase_index;
                if (!phase_index.try_set(rep.to<unsigned>())) return 8;
                const auto phase = phase_index.scaled_by<128>();
                for (::safecpp::range_int<0, UINT32_MAX + 1LL> offset; offset < nf; ++offset) {
                    const auto rotated = range_int{offset.to<unsigned>()} + phase_index;
                    unsigned f = 0;
                    if (!safecpp::try_unsigned_remainder(rotated.to_u64(), nf, &f)) return 8;
                    u64 checksum = 0;
                    u64 start = 0;
                    u64 end = 0;
                    u64 elapsed = 0;
                    if (!sample(fns[f], phase, f == 1 ? 1024u : 8192u, &checksum) ||
                        !monotonic_now_ns(&start) ||
                        !sample(fns[f], phase, f == 1 ? 8192u : 131072u, &checksum) ||
                        !monotonic_now_ns(&end) || sub_overflow(end, start, &elapsed)) {
                        if (!params) engine.shutdown();
                        return 8;
                    }
                    const double elapsed_ns = elapsed;
                    const double ns = elapsed_ns / (f == 1 ? 8192.0 : 131072.0);
                    printf("%s,%u,%s,%s,%u,%.4f,%" PRIu64 "\n",
                           profile,
                           count,
                           name,
                           names[f],
                           rep.to<unsigned>(),
                           ns,
                           checksum);
                }
            }
        }
        if (!params) engine.shutdown();
        fflush(stdout);
    }
}
