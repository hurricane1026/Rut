#include "rut/sim/simulate_engine.h"

#include "core/placement_new.h"
#include "rut/common/byte_span.h"
#include "rut/common/checked_arithmetic.h"
#include "rut/common/checked_index_range.h"
#include "rut/common/range_int.h"
#include "rut/common/route_host.h"
#include "rut/common/types.h"
#include "rut/compiler/rir.h"
#include "rut/compiler/rir_builder.h"
#include "rut/harness/handler_execution.h"
#include "rut/jit/codegen.h"
#include "rut/jit/handler_abi.h"
#include "rut/jit/jit_engine.h"
#include "rut/runtime/access_log.h"
#include "rut/runtime/arena.h"
#include "rut/runtime/connection.h"
#include "rut/runtime/connection_base.h"
#include "rut/runtime/flight_ledger.h"
#include "rut/runtime/format_integer.h"
#include "rut/runtime/http_parser.h"
#include "rut/runtime/route_method.h"
#include "rut/runtime/sim_engine.h"
#include "rut/runtime/traffic_capture.h"
#include "rut/runtime/traffic_replay.h"

#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

namespace rut::sim {

struct FlightSnapshot {
    static void restore(Connection& dst, const Connection& src) {
        FlightLedger::record_submission(dst, src.pending_ops);
    }
};

namespace {

static void reset_module(rir::Module& module) {
    module.~Module();
    ::new (&module) rir::Module();
}

template <size_t N>
[[nodiscard]] static i64 cstr_len(const char (&s)[N]) {
    checked_index_range<N> bytes;
    if (!decltype(bytes)::try_make(N, &bytes)) RUT_TRAP("simulate string capacity invariant");
    for (const auto i : bytes)
        if (s[i.index()] == '\0') return i.value();
    return N;
}

template <size_t N>
static void copy_cstr(char (&dst)[N], const char* src) {
    range_int<0, N> position;
    while (position < N - 1 && src[position.index()]) {
        dst[position.index()] = src[position.index()];
        if (!position.try_set((position + range_constant<1>()).value()))
            RUT_TRAP("simulate string copy exceeds capacity");
    }
    dst[position.index()] = '\0';
}

template <size_t N>
[[nodiscard]] static bool streq(const char (&a)[N], const char (&b)[N]) {
    checked_index_range<N> bytes;
    if (!decltype(bytes)::try_make(N, &bytes)) RUT_TRAP("simulate string capacity invariant");
    for (const auto i : bytes) {
        if (a[i.index()] != b[i.index()]) return false;
        if (a[i.index()] == '\0') return true;
    }
    return false;
}

static bool parse_u32_token(const char* s, u32 len, u32* out) {
    if (len == 0) return false;
    const i64 n = len;
    range_int<0, __int128_t{UINT32_MAX} + 1> v;
    for (::safecpp::range_int<0> i; i < n; ++i) {
        if (s[i.index()] < '0' || s[i.index()] > '9') return false;
        range_int<0, 10> digit;
        if (!digit.try_set(
                (range_int{byte_value(s[i.index()])} - range_int<'0', '0' + 1>{}).value()) ||
            !v.try_set((v.scaled_by<10>() + digit).value()))
            return false;
    }
    *out = v.to<u32>();
    return true;
}

static u8 parse_method_token(const char* s, u32 len, bool* ok) {
    *ok = true;
    if (len == 3 && s[0] == 'A' && s[1] == 'N' && s[2] == 'Y') return kRouteMethodAny;
    if (len == 3 && s[0] == 'G' && s[1] == 'E' && s[2] == 'T') return kRouteMethodGet;
    if (len == 4 && s[0] == 'P' && s[1] == 'O' && s[2] == 'S' && s[3] == 'T')
        return kRouteMethodPost;
    if (len == 3 && s[0] == 'P' && s[1] == 'U' && s[2] == 'T') return kRouteMethodPut;
    if (len == 6 && s[0] == 'D' && s[1] == 'E' && s[2] == 'L' && s[3] == 'E' && s[4] == 'T' &&
        s[5] == 'E')
        return kRouteMethodDelete;
    if (len == 5 && s[0] == 'P' && s[1] == 'A' && s[2] == 'T' && s[3] == 'C' && s[4] == 'H')
        return kRouteMethodPatch;
    if (len == 4 && s[0] == 'H' && s[1] == 'E' && s[2] == 'A' && s[3] == 'D')
        return kRouteMethodHead;
    if (len == 7 && s[0] == 'O' && s[1] == 'P' && s[2] == 'T' && s[3] == 'I' && s[4] == 'O' &&
        s[5] == 'N' && s[6] == 'S')
        return kRouteMethodOptions;
    if (len == 7 && s[0] == 'C' && s[1] == 'O' && s[2] == 'N' && s[3] == 'N' && s[4] == 'E' &&
        s[5] == 'C' && s[6] == 'T')
        return kRouteMethodConnect;
    if (len == 5 && s[0] == 'T' && s[1] == 'R' && s[2] == 'A' && s[3] == 'C' && s[4] == 'E')
        return kRouteMethodTrace;
    *ok = false;
    return 0;
}

static u8 http_route_method_key(HttpMethod method) {
    return route_method_key(method);
}

static u8 log_method(HttpMethod method) {
    switch (method) {
        case HttpMethod::GET:
            return std::to_underlying(LogHttpMethod::Get);
        case HttpMethod::POST:
            return std::to_underlying(LogHttpMethod::Post);
        case HttpMethod::PUT:
            return std::to_underlying(LogHttpMethod::Put);
        case HttpMethod::DELETE:
            return std::to_underlying(LogHttpMethod::Delete);
        case HttpMethod::PATCH:
            return std::to_underlying(LogHttpMethod::Patch);
        case HttpMethod::HEAD:
            return std::to_underlying(LogHttpMethod::Head);
        case HttpMethod::OPTIONS:
            return std::to_underlying(LogHttpMethod::Options);
        case HttpMethod::CONNECT:
            return std::to_underlying(LogHttpMethod::Connect);
        case HttpMethod::TRACE:
            return std::to_underlying(LogHttpMethod::Trace);
        case HttpMethod::Unknown:
            return std::to_underlying(LogHttpMethod::Other);
    }
    return std::to_underlying(LogHttpMethod::Other);
}

static const ManifestUpstream* find_upstream(const Engine& engine, u16 id) {
    checked_index_range<Engine::kMaxUpstreams> upstreams;
    if (!decltype(upstreams)::try_make(engine.upstream_count, &upstreams)) return nullptr;
    for (const auto i : upstreams) {
        if (i.at(engine.upstreams).id == id) return &i.at(engine.upstreams);
    }
    return nullptr;
}

static bool manifest_has_upstream_id(const Manifest& manifest, u16 id) {
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < manifest.upstream_count; ++i) {
        if (manifest.upstreams[i.index()].id == id) return true;
    }
    return false;
}

static bool validate_manifest(const Manifest& manifest) {
    checked_index_range<Manifest::kMaxUpstreams> upstreams;
    checked_index_range<Manifest::kMaxRoutes> routes;
    if (!decltype(upstreams)::try_make(manifest.upstream_count, &upstreams) ||
        !decltype(routes)::try_make(manifest.route_count, &routes))
        return false;
    for (const auto i : upstreams) {
        for (const auto j : upstreams) {
            if (j.value() <= i.value()) continue;
            if (i.at(manifest.upstreams).id == j.at(manifest.upstreams).id) return false;
        }
    }
    for (const auto i : routes) {
        const auto& route = i.at(manifest.routes);
        if (route.action == ManifestAction::Forward &&
            !manifest_has_upstream_id(manifest, route.upstream_id))
            return false;
    }
    return true;
}

static bool rir_function_needs_req_body(const rir::Function& fn) {
    if (fn.blocks == nullptr) return false;
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> bi; bi < fn.block_count; ++bi) {
        const auto& block = fn.blocks[bi.index()];
        if (block.insts == nullptr) continue;
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> ii; ii < block.inst_count; ++ii) {
            if (block.insts[ii.index()].op == rir::Opcode::ReqBody) return true;
        }
    }
    return false;
}

static bool rir_function_needs_uncaptured_transport_metadata(const rir::Function& fn) {
    if (fn.blocks == nullptr) return false;
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> bi; bi < fn.block_count; ++bi) {
        const auto& block = fn.blocks[bi.index()];
        if (block.insts == nullptr) continue;
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> ii; ii < block.inst_count; ++ii) {
            const auto& inst = block.insts[ii.index()];
            if (inst.op == rir::Opcode::ReqConnectionScalar &&
                (inst.imm.i32_val == 1 || inst.imm.i32_val == 2))
                return true;
            if (inst.op == rir::Opcode::ReqRoutingString && inst.imm.i32_val == 2) return true;
            if (inst.op == rir::Opcode::ReqTlsClientCertSha256) return true;
        }
    }
    return false;
}

[[nodiscard]] static bool copy_str_into_arena(MmapArena& arena,
                                              const char* src,
                                              i64 len,
                                              Str* out) {
    if (len < 0) return false;
    range_int<0, INT64_MAX> checked_len;
    if (!checked_len.try_set(len)) return false;
    char* mem = arena.alloc_array<char>(checked_len + range_constant<1>());
    if (!mem) return false;
    for (::safecpp::range_int<0> i; i < len; ++i) mem[i.index()] = src[i.index()];
    mem[len] = '\0';
    out->ptr = mem;
    return out->try_set_len(len);
}

[[nodiscard]] static bool route_matches(const Engine::CompiledRoute& route,
                                        const char* path,
                                        i64 path_len,
                                        RouteParam* out_params = nullptr,
                                        i64* out_param_count = nullptr,
                                        i64 out_param_cap = 0,
                                        i64* out_depth = nullptr,
                                        i64* out_static_segments = nullptr,
                                        u64* out_static_mask = nullptr) {
    using PatternPosition = range_int<0, sizeof(route.pattern) + 1>;
    using PatternByteIndex = range_int<0, sizeof(route.pattern)>;
    using PathPosition = range_int<0, __int128_t{UINT32_MAX} + 1>;
    using PathByteIndex = range_int<0, UINT32_MAX>;
    PatternPosition pattern_len;
    PathPosition path_size;
    if (!pattern_len.try_set(route.pattern_len) || !path_size.try_set(path_len)) return false;
    const auto pattern_last = pattern_len - range_constant<1>();
    const auto path_last = path_size - range_constant<1>();
    PathPosition pi;
    PatternPosition ri;
    PatternPosition param_count;
    PatternPosition stored_param_count;
    PatternPosition depth;
    PatternPosition static_segments;
    const auto advance = []<i64 Begin, __int128_t End>(range_int<Begin, End>& position) {
        return position.try_set((position + range_constant<1>()).value());
    };
    PatternByteIndex r_idx;
    PathByteIndex p_idx;
    const auto prev_pattern_slash = [&](PatternPosition pos) {
        if (pos == 0) return true;
        PatternByteIndex prev_idx;
        return prev_idx.try_set_at_most(pos.max(range_constant<1>()) - range_constant<1>(),
                                        pattern_last) &&
               prev_idx.at(route.pattern) == '/';
    };
    u64 static_mask = 0;
    while (r_idx.try_set_at_most(ri, pattern_last)) {
        const bool kParamSegment = r_idx.at(route.pattern) == ':' && prev_pattern_slash(ri);
        if (kParamSegment) {
            if (!advance(depth)) return false;
            const auto name_start = ri + range_constant<1>();
            if (!ri.try_set(name_start.value())) return false;
            while (r_idx.try_set_at_most(ri, pattern_last) && r_idx.at(route.pattern) != '/')
                if (!advance(ri)) return false;
            const auto name_len = ri - name_start;
            const auto param_start = pi;
            while (p_idx.try_set_at_most(pi, path_last) && path[p_idx.index()] != '/' &&
                   path[p_idx.index()] != '?' && path[p_idx.index()] != '#')
                if (!advance(pi)) return false;
            if (pi.value() == param_start.value()) return false;
            if (out_params && stored_param_count < out_param_cap) {
                decltype(RouteParam::name_len) checked_name_len = 0;
                if (!name_len.to(&checked_name_len)) return false;
                decltype(RouteParam::value_len) value_len = 0;
                if (!(pi - param_start).to(&value_len)) return false;
                range_int<0, kI64ExclusiveEnd> checked_name_start;
                if (!checked_name_start.try_set(name_start.value())) return false;
                range_int<0, kI64ExclusiveEnd> checked_param_start;
                if (!checked_param_start.try_set(param_start.value())) return false;
                out_params[stored_param_count.index()] = {
                    route.pattern + checked_name_start.index(),
                    checked_name_len,
                    path + checked_param_start.index(),
                    value_len};
                if (!advance(stored_param_count)) return false;
            }
            if (!advance(param_count)) return false;
            continue;
        }
        if (!p_idx.try_set_at_most(pi, path_last)) return false;
        if (path[p_idx.index()] == '?' || path[p_idx.index()] == '#') return false;
        if (r_idx.at(route.pattern) != path[p_idx.index()]) return false;
        if (prev_pattern_slash(ri) && r_idx.at(route.pattern) != '/') {
            if (!advance(depth)) return false;
            if (!advance(static_segments)) return false;
            range_int<1, 64> mask_depth;
            if (mask_depth.try_set(depth.value()))
                static_mask |= bit_mask_at<u64>(range_constant<63>() - mask_depth);
        }
        if (!advance(ri) || !advance(pi)) return false;
    }
    if (out_param_count)
        *out_param_count = out_params ? stored_param_count.value() : param_count.value();
    if (out_depth) *out_depth = depth.value();
    if (out_static_segments) *out_static_segments = static_segments.value();
    if (out_static_mask) *out_static_mask = static_mask;
    return true;
}

[[nodiscard]] static const Engine::CompiledRoute* select_route_in_scope(const Engine& engine,
                                                                        u8 method_key,
                                                                        const char* path,
                                                                        i64 path_len,
                                                                        Str host_scope,
                                                                        bool global_scope,
                                                                        RouteParam* out_params,
                                                                        i64* out_param_count,
                                                                        i64 out_param_cap) {
    const Engine::CompiledRoute* best = nullptr;
    i64 best_depth = 0;
    i64 best_static_segments = 0;
    u64 best_static_mask = 0;
    bool best_method_specific = false;
    RouteParam best_params[kMaxRouteParams]{};
    i64 best_param_count = 0;

    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < engine.route_count; ++i) {
        const auto& route = engine.routes[i.index()];
        if (global_scope ? route.host_len != 0
                         : !route_host_equal({route.host, route.host_len}, host_scope))
            continue;
        if (route.method != 0 && route.method != method_key) continue;
        const bool method_specific = route.method != 0;
        RouteParam candidate_params[kMaxRouteParams]{};
        i64 param_count = 0;
        i64 depth = 0;
        i64 static_segments = 0;
        u64 static_mask = 0;
        if (route_matches(route,
                          path,
                          path_len,
                          candidate_params,
                          &param_count,
                          kMaxRouteParams,
                          &depth,
                          &static_segments,
                          &static_mask)) {
            if (best == nullptr || depth > best_depth ||
                (depth == best_depth && static_segments > best_static_segments) ||
                (depth == best_depth && static_segments == best_static_segments &&
                 static_mask > best_static_mask) ||
                (depth == best_depth && static_segments == best_static_segments &&
                 static_mask == best_static_mask && method_specific && !best_method_specific)) {
                best = &route;
                best_depth = depth;
                best_static_segments = static_segments;
                best_static_mask = static_mask;
                best_method_specific = method_specific;
                best_param_count = param_count < out_param_cap ? param_count : out_param_cap;
                for (::safecpp::range_int<0> j; j < best_param_count; ++j)
                    best_params[j.index()] = candidate_params[j.index()];
            }
        }
    }
    if (best) {
        if (out_params) {
            for (::safecpp::range_int<0> i; i < best_param_count; ++i)
                out_params[i.index()] = best_params[i.index()];
        }
        if (out_param_count) *out_param_count = best_param_count;
        return best;
    }
    if (out_param_count) *out_param_count = 0;
    return nullptr;
}

[[nodiscard]] static const Engine::CompiledRoute* select_route(const Engine& engine,
                                                               u8 method_key,
                                                               const char* path,
                                                               i64 path_len,
                                                               Str request_host,
                                                               RouteParam* out_params = nullptr,
                                                               i64* out_param_count = nullptr,
                                                               i64 out_param_cap = 0) {
    if (out_param_count) *out_param_count = 0;
    if (request_host.len.value() != 0) {
        const Engine::CompiledRoute* best = nullptr;
        i64 best_host_score = 0;
        RouteParam best_params[kMaxRouteParams]{};
        i64 best_param_count = 0;
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < engine.route_count; ++i) {
            const auto& first = engine.routes[i.index()];
            if (first.host_len == 0) continue;
            const Str scope{first.host, first.host_len};
            bool previously_seen = false;
            for (::safecpp::range_int<0, UINT32_MAX + 1LL> j; j < i.to<unsigned>(); ++j) {
                const auto& earlier = engine.routes[j.index()];
                if (earlier.host_len != 0 &&
                    route_host_equal({earlier.host, earlier.host_len}, scope)) {
                    previously_seen = true;
                    break;
                }
            }
            if (previously_seen) continue;
            const i64 host_score = route_host_match_score(scope, request_host);
            if (host_score == 0 || host_score <= best_host_score) continue;
            RouteParam scope_params[kMaxRouteParams]{};
            i64 scope_param_count = 0;
            const auto* scope_route = select_route_in_scope(engine,
                                                            method_key,
                                                            path,
                                                            path_len,
                                                            scope,
                                                            false,
                                                            scope_params,
                                                            &scope_param_count,
                                                            out_param_cap);
            if (!scope_route) continue;
            best = scope_route;
            best_host_score = host_score;
            best_param_count = scope_param_count;
            for (::safecpp::range_int<0> j; j < best_param_count; ++j)
                best_params[j.index()] = scope_params[j.index()];
        }
        if (best) {
            if (out_params) {
                for (::safecpp::range_int<0> i; i < best_param_count; ++i)
                    out_params[i.index()] = best_params[i.index()];
            }
            if (out_param_count) *out_param_count = best_param_count;
            return best;
        }
    }
    return select_route_in_scope(
        engine, method_key, path, path_len, {}, true, out_params, out_param_count, out_param_cap);
}

[[nodiscard]] static i64 visible_path_len(Str path) {
    range_int<0, kI64ExclusiveEnd> n;
    while (n < path.len.value() && path.ptr[n.index()] != '?' && path.ptr[n.index()] != '#') ++n;
    return n.value();
}

static u8 non_match_verdict_rank(Verdict verdict) {
    switch (verdict) {
        case Verdict::Mismatch:
            return 0;
        case Verdict::Unsupported:
            return 1;
        case Verdict::Failed:
            return 2;
        case Verdict::Match:
            return 3;
    }
    return 2;
}

static SimulateResult prefer_non_match_result(const SimulateResult& lhs,
                                              const SimulateResult& rhs) {
    return non_match_verdict_rank(lhs.verdict) <= non_match_verdict_rank(rhs.verdict) ? lhs : rhs;
}

static const char* verdict_str(Verdict verdict) {
    switch (verdict) {
        case Verdict::Match:
            return "MATCH";
        case Verdict::Mismatch:
            return "MISMATCH";
        case Verdict::Failed:
            return "FAIL";
        case Verdict::Unsupported:
            return "UNSUPPORTED";
    }
    return "FAIL";
}

static const char* action_str(jit::HandlerAction action) {
    switch (action) {
        case jit::HandlerAction::ReturnStatus:
            return "status";
        case jit::HandlerAction::Forward:
            return "forward";
        case jit::HandlerAction::ForwardBundle:
            return "forward_bundle";
        case jit::HandlerAction::Redirect:
            return "redirect";
        case jit::HandlerAction::Yield:
            return "yield";
    }
    return "unknown";
}

using FormatPosition = range_int<0, __int128_t{UINT32_MAX} + 1>;

static void put_str(char* buf, i64 buf_size, FormatPosition* pos, const char* s) {
    range_int<1, __int128_t{UINT32_MAX} + 1> size;
    if (!size.try_set(buf_size)) return;
    const auto limit = size - range_constant<1>();
    while (*s && *pos < limit.value()) {
        buf[pos->index()] = *s++;
        if (!pos->try_set((*pos + range_constant<1>()).value()))
            RUT_TRAP("simulate output position exceeds capacity");
    }
}

static void put_u64(char* buf, i64 buf_size, FormatPosition* pos, u64 value) {
    if (buf_size <= 0) return;
    char scratch[kFormatIntegerBufferSize];
    const Str digits = format_unsigned_integer(value, scratch);
    range_int<1, kFormatIntegerBufferSize + 1> length;
    if (!length.try_set(digits.len.value())) return;
    FormatPosition position;
    if (!position.try_set(pos->value())) return;
    range_int<1, kI64ExclusiveEnd> size;
    if (!size.try_set(buf_size)) return;
    const auto limit_wide = size - range_constant<1>();
    range_int<0, kI64ExclusiveEnd> limit;
    if (!limit.try_set(limit_wide.value())) return;
    range_int<0, kFormatIntegerBufferSize> digit_index;
    while (digit_index.value() < length.value() && position.value() < limit.value()) {
        range_int<0, INT64_MAX> body_position;
        if (!body_position.try_set(position.value())) return;
        const auto next_position = body_position + range_constant<1>();
        buf[body_position.index()] = digits.ptr[digit_index.index()];
        if (!position.try_set(next_position.value())) return;
        const auto next_digit = digit_index + range_constant<1>();
        if (next_digit.value() == length.value()) break;
        if (!digit_index.try_set(next_digit.value())) return;
    }
    *pos = position;
}

}  // namespace

bool ModuleContext::init(u32 func_cap, u32 struct_cap) {
    destroy();

    if (!arena.init(4096)) return false;

    rir::Module next{};
    next.name = {"simulate_manifest", 17};
    next.arena = &arena;
    next.func_cap = func_cap == 0 ? 1 : func_cap;
    next.functions = arena.alloc_array<rir::Function>(next.func_cap);
    if (!next.functions) {
        arena.destroy();
        reset_module(module);
        return false;
    }
    next.struct_cap = struct_cap == 0 ? 1 : struct_cap;
    next.struct_defs = arena.alloc_array<rir::StructDef*>(next.struct_cap);
    if (!next.struct_defs) {
        arena.destroy();
        reset_module(module);
        return false;
    }

    module = next;
    return true;
}

void ModuleContext::destroy() {
    arena.destroy();
    reset_module(module);
}

bool load_manifest(const char* path, Manifest& out) {
    out = Manifest{};
    Manifest parsed{};

    const i32 kFd = ::open(path, O_RDONLY);
    if (kFd < 0) return false;

    struct stat st;
    if (fstat(kFd, &st) < 0) {
        ::close(kFd);
        return false;
    }
    if (st.st_size <= 0) {
        ::close(kFd);
        return true;
    }
    range_int<0, __int128_t{UINT32_MAX} + 1> map_size;
    if (!map_size.try_set(st.st_size)) {
        ::close(kFd);
        return false;
    }

    void* map = mmap(nullptr, map_size.to_u64(), PROT_READ, MAP_PRIVATE, kFd, 0);
    ::close(kFd);
    if (map == MAP_FAILED) return false;

    const char* data = static_cast<const char*>(map);
    const i64 kSize = map_size.value();
    const auto map_last = map_size - range_constant<1>();
    range_int<0, __int128_t{UINT32_MAX} + 1> pos;
    range_int<0, UINT32_MAX> byte_idx;
    const auto advance_position = [&] {
        if (!pos.try_set((pos + range_constant<1>()).value()))
            RUT_TRAP("simulate manifest cursor exceeds mapped input");
    };

    while (pos < kSize) {
        while (byte_idx.try_set_at_most(pos, map_last) &&
               (data[byte_idx.index()] == ' ' || data[byte_idx.index()] == '\t' ||
                data[byte_idx.index()] == '\r'))
            advance_position();
        if (!byte_idx.try_set_at_most(pos, map_last)) break;
        if (data[byte_idx.index()] == '\n') {
            advance_position();
            continue;
        }
        if (data[byte_idx.index()] == '#') {
            while (byte_idx.try_set_at_most(pos, map_last) && data[byte_idx.index()] != '\n')
                advance_position();
            continue;
        }

        struct Token {
            const char* ptr = nullptr;
            u32 len = 0;
        };
        Token tokens[5]{};
        range_int<0, 6> tok_count;
        while (byte_idx.try_set_at_most(pos, map_last) && data[byte_idx.index()] != '\n') {
            while (byte_idx.try_set_at_most(pos, map_last) &&
                   (data[byte_idx.index()] == ' ' || data[byte_idx.index()] == '\t' ||
                    data[byte_idx.index()] == '\r'))
                advance_position();
            if (!byte_idx.try_set_at_most(pos, map_last) || data[byte_idx.index()] == '\n' ||
                data[byte_idx.index()] == '#')
                break;
            range_int<0, 5> tok_slot;
            if (!tok_slot.try_set(tok_count.value())) {
                munmap(map, map_size.to_u64());
                return false;
            }
            const auto token_start = pos;
            tok_slot.at(tokens).ptr = data + byte_idx.index();
            while (byte_idx.try_set_at_most(pos, map_last) && data[byte_idx.index()] != '\n' &&
                   data[byte_idx.index()] != ' ' && data[byte_idx.index()] != '\t' &&
                   data[byte_idx.index()] != '\r')
                advance_position();
            range_int<0, __int128_t{UINT32_MAX} + 1> token_len;
            if (!token_len.try_set((pos - token_start).value()) ||
                !token_len.to(&tok_slot.at(tokens).len)) {
                munmap(map, map_size.to_u64());
                return false;
            }
            if (!tok_count.try_set((tok_count + range_constant<1>()).value()))
                RUT_TRAP("simulate manifest token count exceeds capacity");
        }
        while (byte_idx.try_set_at_most(pos, map_last) && data[byte_idx.index()] != '\n')
            advance_position();
        if (byte_idx.try_set_at_most(pos, map_last) && data[byte_idx.index()] == '\n')
            advance_position();
        if (tok_count == 0) continue;

        if (tokens[0].len == 8 && __builtin_memcmp(tokens[0].ptr, "upstream", 8) == 0) {
            if (tok_count != 3 || parsed.upstream_count >= Manifest::kMaxUpstreams) {
                munmap(map, map_size.to_u64());
                return false;
            }
            u32 id = 0;
            if (!parse_u32_token(tokens[1].ptr, tokens[1].len, &id) || id > 65535) {
                munmap(map, map_size.to_u64());
                return false;
            }
            auto& up = parsed.upstreams[parsed.upstream_count];
            if (tokens[2].len >= sizeof(up.name)) {
                munmap(map, map_size.to_u64());
                return false;
            }
            if (!(range_int{parsed.upstream_count} + range_constant<1>())
                     .to(&parsed.upstream_count)) {
                munmap(map, map_size.to_u64());
                return false;
            }
            up.id = bounded_remainder<65536>(id).to<u16>();
            const i64 copy_len = tokens[2].len;
            for (::safecpp::range_int<0> i; i < copy_len; ++i)
                up.name[i.index()] = tokens[2].ptr[i.index()];
            up.name[copy_len] = '\0';
            continue;
        }

        if (tokens[0].len == 5 && __builtin_memcmp(tokens[0].ptr, "route", 5) == 0) {
            if (tok_count != 5 || parsed.route_count >= Manifest::kMaxRoutes) {
                munmap(map, map_size.to_u64());
                return false;
            }
            bool method_ok = false;
            const u8 kMethod = parse_method_token(tokens[1].ptr, tokens[1].len, &method_ok);
            if (!method_ok) {
                munmap(map, map_size.to_u64());
                return false;
            }
            const auto route_slot = range_int{parsed.route_count};
            if (!(route_slot + range_constant<1>()).to(&parsed.route_count)) {
                munmap(map, map_size.to_u64());
                return false;
            }
            auto& route = parsed.routes[route_slot.index()];
            route.method = kMethod;
            if (tokens[2].len >= sizeof(route.pattern)) {
                munmap(map, map_size.to_u64());
                return false;
            }
            const i64 kPatternLen = tokens[2].len;
            for (::safecpp::range_int<0> i; i < kPatternLen; ++i)
                route.pattern[i.index()] = tokens[2].ptr[i.index()];
            route.pattern[kPatternLen] = '\0';

            if (tokens[3].len == 6 && __builtin_memcmp(tokens[3].ptr, "status", 6) == 0) {
                u32 code = 0;
                if (!parse_u32_token(tokens[4].ptr, tokens[4].len, &code) || code > 65535) {
                    munmap(map, map_size.to_u64());
                    return false;
                }
                route.action = ManifestAction::ReturnStatus;
                route.status_code = bounded_remainder<65536>(code).to<u16>();
            } else if ((tokens[3].len == 7 && __builtin_memcmp(tokens[3].ptr, "forward", 7) == 0) ||
                       (tokens[3].len == 5 && __builtin_memcmp(tokens[3].ptr, "proxy", 5) == 0)) {
                u32 id = 0;
                if (!parse_u32_token(tokens[4].ptr, tokens[4].len, &id) || id > 65535) {
                    munmap(map, map_size.to_u64());
                    return false;
                }
                route.action = ManifestAction::Forward;
                route.upstream_id = bounded_remainder<65536>(id).to<u16>();
            } else {
                munmap(map, map_size.to_u64());
                return false;
            }
            continue;
        }

        munmap(map, map_size.to_u64());
        return false;
    }

    const bool kOk = validate_manifest(parsed);
    munmap(map, map_size.to_u64());
    if (kOk) out = parsed;
    return kOk;
}

bool build_module_from_manifest(const Manifest& manifest, ModuleContext& ctx) {
    checked_index_range<Manifest::kMaxRoutes> routes;
    if (!checked_index_range<Manifest::kMaxRoutes>::try_make(manifest.route_count, &routes))
        return false;
    if (!ctx.init(manifest.route_count == 0 ? 1 : manifest.route_count)) return false;
    const auto kFail = [&ctx]() {
        ctx.destroy();
        return false;
    };

    rir::Builder b;
    b.init(&ctx.module);

    for (const auto route_index : routes) {
        char name_buf[32];
        __builtin_memcpy(name_buf, "route_", 6);
        char digits[kFormatIntegerBufferSize];
        const Str route_number = format_unsigned_integer(route_index.to_u64(), digits);
        range_int<1, kFormatIntegerBufferSize + 1> number_length;
        if (!number_length.try_set(route_number.len.value())) return kFail();
        const auto name_length_wide = range_constant<6>() + number_length;
        range_int<0, sizeof(name_buf)> name_length;
        if (!name_length.try_set(name_length_wide.value())) return kFail();
        __builtin_memcpy(name_buf + 6, route_number.ptr, number_length.to_u64());
        name_buf[name_length.index()] = '\0';

        Str name;
        if (!copy_str_into_arena(ctx.arena, name_buf, name_length.index(), &name)) return kFail();
        Str pattern;
        if (!copy_str_into_arena(ctx.arena,
                                 manifest.routes[route_index.index()].pattern,
                                 cstr_len(manifest.routes[route_index.index()].pattern),
                                 &pattern))
            return kFail();

        auto fn = b.create_function(name, pattern, manifest.routes[route_index.index()].method);
        if (!fn) return kFail();
        auto entry = b.create_block(fn.value(), {"entry", 5});
        if (!entry) return kFail();
        b.set_insert_point(fn.value(), entry.value());

        if (manifest.routes[route_index.index()].action == ManifestAction::ReturnStatus) {
            if (!b.emit_ret_status(manifest.routes[route_index.index()].status_code))
                return kFail();
        } else {
            auto upstream = b.emit_const_i32(manifest.routes[route_index.index()].upstream_id);
            if (!upstream) return kFail();
            if (!b.emit_ret_forward(upstream.value())) return kFail();
        }
    }

    return true;
}

static SimulateResult finalize_handler_result(const Engine& engine,
                                              const CaptureEntry& entry,
                                              SimulateResult result,
                                              const jit::HandlerResult& unpacked) {
    if (unpacked.action == jit::HandlerAction::Yield) {
        result.verdict = Verdict::Failed;
        return result;
    }

    result.action = unpacked.action;
    if (unpacked.action == jit::HandlerAction::ReturnStatus) {
        result.actual_status = unpacked.status_code;
        result.verdict =
            (unpacked.status_code == entry.resp_status && entry.upstream_name[0] == '\0')
                ? Verdict::Match
                : Verdict::Mismatch;
        return result;
    }

    if (unpacked.action == jit::HandlerAction::Forward) {
        const auto* upstream = find_upstream(engine, unpacked.upstream_id);
        if (!upstream) {
            result.verdict = Verdict::Failed;
            return result;
        }
        copy_cstr(result.actual_upstream, upstream->name);
        result.verdict = streq(result.actual_upstream, result.expected_upstream)
                             ? Verdict::Match
                             : Verdict::Mismatch;
        return result;
    }

    if (unpacked.action == jit::HandlerAction::Redirect) {
        result.verdict = Verdict::Unsupported;
        return result;
    }

    result.verdict = Verdict::Unsupported;
    return result;
}

static SimulateResult drive_handler_to_completion(const Engine& engine,
                                                  const Engine::CompiledRoute& route,
                                                  const CaptureEntry& entry,
                                                  Connection& conn,
                                                  harness::HandlerExecution execution,
                                                  harness::DeterministicEnvironment environment,
                                                  SimulateResult result,
                                                  u32 max_yields);

template <u32 N>
static void copy_char_array(char (&dst)[N], const char (&src)[N]) {
    checked_index_range<N> bytes;
    if (!decltype(bytes)::try_make(N, &bytes)) RUT_TRAP("simulate array capacity invariant");
    for (const auto i : bytes) i.at(dst) = i.at(src);
}

[[nodiscard]] static Str copy_req_path_canon(const Connection& src, Connection& dst) {
    size_t distance = 0;
    range_int<0, Connection::kMaxReqPathLen> offset;
    if (byte_span_offset_within(
            src.req_path, sizeof(src.req_path), src.req_path_canon.ptr, sizeof(char), &distance) &&
        offset.try_set(distance))
        return {dst.req_path + offset.index(), src.req_path_canon.len.value()};
    return src.req_path_canon;
}

static void copy_sim_connection_state(Connection& dst, const Connection& src) {
    dst.reset();

    dst.on_recv = src.on_recv;
    dst.on_send = src.on_send;
    dst.on_upstream_recv = src.on_upstream_recv;
    dst.on_upstream_send = src.on_upstream_send;
    dst.fd = src.fd;
    dst.id = src.id;
    dst.state = src.state;
    dst.shard_id = src.shard_id;
    dst.flags = src.flags;
    dst.timer_slot = src.timer_slot;
    dst.upstream_fd = src.upstream_fd;
    dst.upstream_idx = src.upstream_idx;
    dst.handler_state = src.handler_state;
    dst.pending_yield_kind = src.pending_yield_kind;
    dst.resume_event_kind = src.resume_event_kind;
    dst.resume_event_result = src.resume_event_result;
    dst.handler_ctx = nullptr;
    dst.pending_handler_fn = src.pending_handler_fn;
    dst.handler_gen = src.handler_gen;
    dst.request_config = src.request_config;
    dst.yield_timespec = src.yield_timespec;
    dst.yield_timer_gen = src.yield_timer_gen;
    dst.yield_timer_owners = src.yield_timer_owners;
    dst.keep_alive = src.keep_alive;
    dst.tls_active = src.tls_active;
    dst.tls_handshake_complete = src.tls_handshake_complete;
    dst.tls = src.tls;
    dst.copy_downstream_transport_state_from(src);
    dst.copy_http1_pipeline_state_from(src);
    dst.req_header_end = src.req_header_end;
    dst.req_content_length = src.req_content_length;
    dst.req_initial_send_len = src.req_initial_send_len;
    dst.req_malformed = src.req_malformed;
    dst.req_client_has_content_length = src.req_client_has_content_length;
    dst.req_client_content_length_count = src.req_client_content_length_count;
    dst.req_client_transfer_encoding = src.req_client_transfer_encoding;
    dst.req_body_mode = src.req_body_mode;
    dst.req_body_remaining = src.req_body_remaining;
    dst.req_chunk_parser = src.req_chunk_parser;
    dst.resp_body_mode = src.resp_body_mode;
    dst.resp_body_remaining = src.resp_body_remaining;
    dst.resp_chunk_parser = src.resp_chunk_parser;
    dst.resp_body_sent = src.resp_body_sent;
    dst.upstream_send_len = src.upstream_send_len;
    dst.recv_armed = src.recv_armed;
    dst.send_armed = src.send_armed;
    dst.upstream_recv_armed = src.upstream_recv_armed;
    dst.upstream_send_armed = src.upstream_send_armed;
    dst.yield_armed = src.yield_armed;
    dst.yield_timeout_armed = src.yield_timeout_armed;
    dst.resp_status = src.resp_status;
    dst.req_method = src.req_method;
    dst.downstream_req_size = src.downstream_req_size;
    dst.req_size = src.req_size;
    dst.peer_addr = src.peer_addr;
    dst.peer_port = src.peer_port;
    copy_char_array(dst.routing_host_bytes, src.routing_host_bytes);
    dst.routing_host_length = src.routing_host_length;
    copy_char_array(dst.req_path, src.req_path);
    dst.req_path_canon = copy_req_path_canon(src, dst);
    dst.target_transform_id = src.target_transform_id;
    dst.target_transform_recorded = src.target_transform_recorded;
    dst.upstream_us = src.upstream_us;
    copy_char_array(dst.upstream_name, src.upstream_name);
    dst.upstream_start_us = src.upstream_start_us;
    // The source loop owns the staged header bytes.
    dst.capture_header_len = 0;
    dst.req_start_us = src.req_start_us;
    FlightSnapshot::restore(dst, src);
}

static SimulateResult simulate_resume_candidate(const Engine& engine,
                                                const Engine::CompiledRoute& route,
                                                const CaptureEntry& entry,
                                                Connection& conn,
                                                harness::HandlerExecution execution,
                                                harness::DeterministicEnvironment environment,
                                                const jit::HandlerResult& yielded,
                                                jit::YieldKind resume_kind,
                                                SimulateResult result,
                                                u32 max_yields) {
    execution.connection = &conn;
    harness::DeterministicCompletion completion{};
    const auto completion_status =
        resume_kind == jit::YieldKind::Timer
            ? environment.complete_timer(yielded.yield_payload_u32(), ~u64{0}, completion)
            : environment.complete_now(
                  resume_kind, rut::sim_synthetic_resume_result(resume_kind), completion);
    if (completion_status != harness::CompletionStatus::Ready) {
        result.verdict = Verdict::Failed;
        return result;
    }
    execution.apply_resume(yielded, completion.kind, completion.result);
    return drive_handler_to_completion(
        engine, route, entry, conn, execution, environment, result, max_yields);
}

static SimulateResult drive_handler_to_completion(const Engine& engine,
                                                  const Engine::CompiledRoute& route,
                                                  const CaptureEntry& entry,
                                                  Connection& conn,
                                                  harness::HandlerExecution execution,
                                                  harness::DeterministicEnvironment environment,
                                                  SimulateResult result,
                                                  u32 max_yields) {
    if (result.yield_count >= max_yields) {
        result.verdict = Verdict::Failed;
        return result;
    }

    jit::HandlerResult unpacked{};
    for (auto iter = ::rut::checked_loop_start<UINT32_MAX + 1LL>(result.yield_count);
         iter < max_yields;
         ++iter) {
        execution.connection = &conn;
        unpacked = execution.invoke();
        if (conn.target_transform_recorded) {
            result.verdict = Verdict::Unsupported;
            return result;
        }
        if (unpacked.action != jit::HandlerAction::Yield) break;
        if (!(range_int{result.yield_count} + range_constant<1>()).to(&result.yield_count)) {
            result.verdict = Verdict::Failed;
            return result;
        }

        if (unpacked.yield_kind == jit::YieldKind::Any && unpacked.yield_payload_u32() != 0u) {
            Connection recv_conn;
            copy_sim_connection_state(recv_conn, conn);
            const SimulateResult recv_result = simulate_resume_candidate(engine,
                                                                         route,
                                                                         entry,
                                                                         recv_conn,
                                                                         execution,
                                                                         environment,
                                                                         unpacked,
                                                                         jit::YieldKind::Recv,
                                                                         result,
                                                                         max_yields);
            if (recv_result.verdict == Verdict::Match) return recv_result;

            Connection timer_conn;
            copy_sim_connection_state(timer_conn, conn);
            const SimulateResult timer_result = simulate_resume_candidate(engine,
                                                                          route,
                                                                          entry,
                                                                          timer_conn,
                                                                          execution,
                                                                          environment,
                                                                          unpacked,
                                                                          jit::YieldKind::Timer,
                                                                          result,
                                                                          max_yields);
            if (timer_result.verdict == Verdict::Match) return timer_result;
            return prefer_non_match_result(recv_result, timer_result);
        }

        jit::YieldKind resume_kind = unpacked.yield_kind;
        if (resume_kind == jit::YieldKind::Any) resume_kind = jit::YieldKind::Recv;
        harness::DeterministicCompletion completion{};
        const auto completion_status =
            resume_kind == jit::YieldKind::Timer
                ? environment.complete_timer(unpacked.yield_payload_u32(), ~u64{0}, completion)
                : environment.complete_now(
                      resume_kind, rut::sim_synthetic_resume_result(resume_kind), completion);
        if (completion_status != harness::CompletionStatus::Ready) {
            result.verdict = Verdict::Failed;
            return result;
        }
        execution.apply_resume(unpacked, completion.kind, completion.result);
    }

    return finalize_handler_result(engine, entry, result, unpacked);
}

bool Engine::init(const rir::Module& module,
                  const ManifestUpstream* upstream_list,
                  u32 upstreams_len) {
    shutdown();
    if (upstreams_len > kMaxUpstreams || module.func_count > kMaxRoutes) return false;

    auto fail = [this]() {
        shutdown();
        return false;
    };

    if (!jit.init()) return false;
    auto cg = jit::codegen(module);
    if (!cg.ok) return fail();
    if (!jit.compile(cg.mod, cg.ctx)) return fail();

    CompiledRoute next_routes[kMaxRoutes]{};
    ManifestUpstream next_upstreams[kMaxUpstreams]{};
    u32 next_route_count = 0;
    const auto copy_route_text = []<size_t Capacity>(char (&destination)[Capacity],
                                                     const char* source,
                                                     range_int<0, __int128_t{Capacity}> end) {
        checked_index_range<Capacity - 1> slots;
        if (!decltype(slots)::try_make(end.value(), &slots))
            RUT_TRAP("Simulator route text length invariant violated");
        for (const auto slot : slots) slot.at(destination) = source[slot.index()];
        end.at(destination) = '\0';
    };
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < upstreams_len; ++i)
        next_upstreams[i.index()] = upstream_list[i.index()];

    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < module.func_count; ++i) {
        const auto& fn = module.functions[i.index()];
        range_int<0, kMaxRoutes> route_slot;
        if (!route_slot.try_set(next_route_count)) return fail();
        char symbol[256];
        jit::format_handler_symbol(fn.name, symbol, sizeof(symbol));

        void* addr = jit.lookup(symbol);
        if (!addr) return fail();

        range_int<0, sizeof(next_routes[0].pattern)> pattern_end;
        range_int<0, sizeof(next_routes[0].host)> host_end;
        if (!pattern_end.try_set(fn.route_pattern.len.value()) ||
            !host_end.try_set(fn.route_host.len.value()) ||
            (host_end != 0 && !route_host_pattern_valid(fn.route_host)))
            return fail();

        auto& route = route_slot.at(next_routes);
        next_route_count = (route_slot + range_constant<1>()).to<decltype(next_route_count)>();
        route.method = route_method_key_from_legacy_char(fn.http_method);
        route.pattern_len = pattern_end.to<decltype(route.pattern_len)>();
        copy_route_text(route.pattern, fn.route_pattern.ptr, pattern_end);
        route.host_len = host_end.to<decltype(route.host_len)>();
        copy_route_text(route.host, fn.route_host.ptr, host_end);
        route.fn = reinterpret_cast<jit::HandlerFn>(addr);
        route.needs_req_body = rir_function_needs_req_body(fn);
        route.needs_uncaptured_transport_metadata =
            rir_function_needs_uncaptured_transport_metadata(fn);
    }

    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < next_route_count; ++i)
        routes[i.index()] = next_routes[i.index()];
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < upstreams_len; ++i)
        upstreams[i.index()] = next_upstreams[i.index()];
    route_count = next_route_count;
    upstream_count = upstreams_len;
    return true;
}

void Engine::shutdown() {
    jit.shutdown();
    route_count = 0;
    upstream_count = 0;
}

SimulateResult simulate_one(Engine& engine, const CaptureEntry& entry) {
    SimulateResult result{};
    result.expected_status = entry.resp_status;
    copy_cstr(result.expected_upstream, entry.upstream_name);

    HttpParser parser{};
    ParsedRequest req{};
    parser.reset();
    req.reset();
    if (parser.parse(entry.raw_headers, entry.raw_header_len, &req) != ParseStatus::Complete) {
        result.verdict = Verdict::Failed;
        return result;
    }

    result.method = log_method(req.method);
    const i64 visible_length = visible_path_len(req.path);
    constexpr i64 kDisplayPathCapacity = sizeof(result.path) - 1;
    const i64 copy_len =
        visible_length < kDisplayPathCapacity ? visible_length : kDisplayPathCapacity;
    for (::safecpp::range_int<0> i; i < copy_len; ++i)
        result.path[i.index()] = req.path.ptr[i.index()];
    result.path[copy_len] = '\0';

    Connection conn;
    conn.reset();
    conn.peer_port = entry.peer_port;
    bool has_host_scope = false;
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < engine.route_count; ++i) {
        if (engine.routes[i.index()].host_len != 0) {
            has_host_scope = true;
            break;
        }
    }
    if (has_host_scope && !conn.capture_routing_host(req)) {
        result.action = jit::HandlerAction::ReturnStatus;
        result.actual_status = 400;
        result.verdict = entry.resp_status == 400 && entry.upstream_name[0] == '\0'
                             ? Verdict::Match
                             : Verdict::Mismatch;
        return result;
    }

    RouteParam route_params[kMaxRouteParams]{};
    i64 route_param_count = 0;
    const auto* route = select_route(engine,
                                     http_route_method_key(req.method),
                                     req.path.ptr,
                                     visible_length,
                                     conn.routing_host(),
                                     route_params,
                                     &route_param_count,
                                     kMaxRouteParams);
    if (!route) {
        result.action = jit::HandlerAction::ReturnStatus;
        result.actual_status = 200;
        result.verdict = (entry.resp_status == 200 && entry.upstream_name[0] == '\0')
                             ? Verdict::Match
                             : Verdict::Mismatch;
        return result;
    }
    if (route->needs_req_body) {
        result.verdict = Verdict::Unsupported;
        return result;
    }
    if (route->needs_uncaptured_transport_metadata) {
        result.verdict = Verdict::Unsupported;
        return result;
    }

    SlicePool json_pool;
    if (!json_pool.init(64)) {
        result.verdict = Verdict::Failed;
        return result;
    }
    conn.json_arena.backend.pool = &json_pool;
    harness::HandlerExecution execution{};
    execution.init(route->fn, &conn, entry.raw_headers, entry.raw_header_len);
    decltype(execution.frame.context.route_param_count) route_param_count_u32 = 0;
    if (!range_int{route_param_count}.to(&route_param_count_u32)) {
        result.verdict = Verdict::Failed;
        return result;
    }
    execution.frame.context.route_param_count = route_param_count_u32;
    for (::safecpp::range_int<0> i; i < route_param_count; ++i)
        execution.frame.context.route_params[i.index()] = route_params[i.index()];

    // Drive the handler's state machine to completion. Yields are the
    // handler's signal "I need I/O, resume me with state=next_state".
    // In simulate mode we skip the actual I/O (timers don't tick, no
    // sockets open) and just advance the state — the point of this
    // engine is to verify the routing/branching logic offline, not to
    // reproduce wall-clock latency.
    //
    // Cap iteration to catch infinite-yield bugs (handler claiming it
    // needs to yield but never setting a terminal state). kMaxHandlerYields
    // is deliberately small: real handlers yield at most a handful of times
    // per spec (submit + wait batches, not loops).
    static constexpr u32 kMaxHandlerYields = 32;
    harness::DeterministicEnvironment environment{};
    result = drive_handler_to_completion(
        engine, *route, entry, conn, execution, environment, result, kMaxHandlerYields);
    conn.reset();
    json_pool.destroy();
    return result;
}

SimulateSummary simulate_file(Engine& engine, ReplayReader& reader) {
    SimulateSummary summary{};
    CaptureEntry entry{};
    while (reader.next(entry) == 0) {
        if (!try_add_to(&summary.total, u64{1}))
            RUT_TRAP("simulate capture count exceeds declared domain");
        const SimulateResult kSimResult = simulate_one(engine, entry);
        accumulate_summary(summary, kSimResult.verdict);
    }
    finalize_summary(summary, reader);
    return summary;
}

void accumulate_summary(SimulateSummary& summary, Verdict verdict) {
    switch (verdict) {
        case Verdict::Match:
            if (!try_add_to(&summary.matched, u64{1}))
                RUT_TRAP("simulate classification count exceeds declared domain");
            break;
        case Verdict::Mismatch:
            if (!try_add_to(&summary.mismatched, u64{1}))
                RUT_TRAP("simulate classification count exceeds declared domain");
            break;
        case Verdict::Failed:
            if (!try_add_to(&summary.failed, u64{1}))
                RUT_TRAP("simulate classification count exceeds declared domain");
            break;
        case Verdict::Unsupported:
            if (!try_add_to(&summary.unsupported, u64{1}))
                RUT_TRAP("simulate classification count exceeds declared domain");
            break;
    }
}

[[nodiscard]] static bool try_finalize_summary(SimulateSummary& summary,
                                               const ReplayReader& reader) {
    const u64 kExpectedTotal = reader.entry_count();
    if (summary.total < kExpectedTotal) {
        u64 missing = 0;
        if (sub_overflow(kExpectedTotal, summary.total, &missing)) return false;
        auto next = summary;
        if (!try_add_to(&next.failed, missing)) return false;
        next.total = kExpectedTotal;
        summary = next;
    }
    return true;
}

void finalize_summary(SimulateSummary& summary, const ReplayReader& reader) {
    if (!try_finalize_summary(summary, reader))
        RUT_TRAP("simulate summary exceeds declared count domain");
}

u32 format_result(const SimulateResult& result, char* buf, u32 buf_size) {
    const i64 kBufSize = buf_size;
    FormatPosition pos;
    put_str(buf, kBufSize, &pos, verdict_str(result.verdict));
    put_str(buf, kBufSize, &pos, " ");

    static const char* const kMethodNames[] = {
        "GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "CONNECT", "TRACE", "OTHER"};
    const u8 kMethodIdx = result.method < 10 ? result.method : 9;
    put_str(buf, kBufSize, &pos, kMethodNames[kMethodIdx]);
    put_str(buf, kBufSize, &pos, " ");
    put_str(buf, kBufSize, &pos, result.path[0] ? result.path : "/");
    put_str(buf, kBufSize, &pos, " ");
    put_str(buf, kBufSize, &pos, action_str(result.action));
    put_str(buf, kBufSize, &pos, " ");

    if (result.action == jit::HandlerAction::Forward) {
        put_str(buf, kBufSize, &pos, result.expected_upstream[0] ? result.expected_upstream : "-");
        put_str(buf, kBufSize, &pos, " -> ");
        put_str(buf, kBufSize, &pos, result.actual_upstream[0] ? result.actual_upstream : "-");
    } else if (result.action == jit::HandlerAction::Yield) {
        put_str(buf, kBufSize, &pos, "- -> -");
    } else if (result.verdict == Verdict::Failed || result.verdict == Verdict::Unsupported) {
        put_u64(buf, kBufSize, &pos, result.expected_status);
        put_str(buf, kBufSize, &pos, " -> -");
    } else {
        put_u64(buf, kBufSize, &pos, result.expected_status);
        put_str(buf, kBufSize, &pos, " -> ");
        put_u64(buf, kBufSize, &pos, result.actual_status);
    }

    const auto next = pos + range_constant<1>();
    if (next < kBufSize) {
        buf[pos.index()] = '\n';
        if (!pos.try_set(next.value())) RUT_TRAP("simulate output newline exceeds capacity");
    }
    if (pos < kBufSize) buf[pos.index()] = '\0';
    decltype(buf_size) out_pos = 0;
    if (!pos.to(&out_pos)) return 0;
    return out_pos;
}

u32 format_summary(const SimulateSummary& summary, char* buf, u32 buf_size) {
    const i64 kBufSize = buf_size;
    FormatPosition pos;
    put_str(buf, kBufSize, &pos, "--- Simulate Summary ---\n");
    put_str(buf, kBufSize, &pos, "Total: ");
    put_u64(buf, kBufSize, &pos, summary.total);
    put_str(buf, kBufSize, &pos, "\nMatched: ");
    put_u64(buf, kBufSize, &pos, summary.matched);
    put_str(buf, kBufSize, &pos, "\nMismatched: ");
    put_u64(buf, kBufSize, &pos, summary.mismatched);
    put_str(buf, kBufSize, &pos, "\nFailed: ");
    put_u64(buf, kBufSize, &pos, summary.failed);
    put_str(buf, kBufSize, &pos, "\nUnsupported: ");
    put_u64(buf, kBufSize, &pos, summary.unsupported);
    const auto next = pos + range_constant<1>();
    if (next < kBufSize) {
        buf[pos.index()] = '\n';
        if (!pos.try_set(next.value())) RUT_TRAP("simulate output newline exceeds capacity");
    }
    if (pos < kBufSize) buf[pos.index()] = '\0';
    decltype(buf_size) out_pos = 0;
    if (!pos.to(&out_pos)) return 0;
    return out_pos;
}

}  // namespace rut::sim
