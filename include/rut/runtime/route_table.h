#pragma once

#include "core/expected.h"
#include "rut/common/byte_span.h"
#include "rut/common/checked_arithmetic.h"
#include "rut/common/checked_index_range.h"
#include "rut/common/failure_policy.h"
#include "rut/common/forward_preflight.h"
#include "rut/common/forward_target_transform.h"
#include "rut/common/http_header_validation.h"
#include "rut/common/load_balance.h"
#include "rut/common/mapped_unique.h"
#include "rut/common/range_int.h"
#include "rut/common/redirect_policy.h"
#include "rut/common/response_policy.h"
#include "rut/common/route_host.h"
#include "rut/common/shard_limits.h"
#include "rut/common/strict_local_response.h"
#include "rut/common/types.h"
#include "rut/common/upstream_health.h"
#include "rut/common/upstream_tls.h"
#include "rut/jit/art_jit_codegen.h"  // ArtJitMatchFn typedef (LLVM-free)
#include "rut/jit/handler_abi.h"
#include "rut/runtime/epoch_pin.h"
#include "rut/runtime/error.h"
#include "rut/runtime/es256_policy.h"
#include "rut/runtime/http_cache.h"
#include "rut/runtime/http_compress.h"
#include "rut/runtime/mapped_array.h"
#include "rut/runtime/rate_limit_key.h"
#include "rut/runtime/route_art.h"
#include "rut/runtime/route_canon.h"   // canonicalize_request
#include "rut/runtime/route_select.h"  // path_has_param_segment
#include "rut/runtime/route_trie.h"
#include "rut/runtime/rs256_policy.h"
#include "rut/runtime/ws_handshake.h"
#include "rut/runtime/ws_terminate.h"  // WsMessageHandlerFn (terminate-mode routes)
#include "safecpp/cstring_view.h"

#include <netinet/in.h>
#include <string.h>

namespace rut {

namespace rir {
struct Module;
}

struct RouteConfig;
class EndpointTableStore;
bool register_jit_routes(RouteConfig& cfg, const rir::Module& mod, jit::JitEngine& engine);
bool register_jit_routes_for_internal_propagation(RouteConfig& cfg,
                                                  const rir::Module& mod,
                                                  jit::JitEngine& engine);
namespace detail {
bool register_verified_jit_routes(RouteConfig& cfg, const rir::Module& mod, jit::JitEngine& engine);
}

enum class ExactStrictLocalResponseMatchState : u8 {
    InvalidInput = 0,
    Miss = 1,
    Match = 2,
};

struct ExactStrictLocalResponseMatchResult {
    ExactStrictLocalResponseMatchState state = ExactStrictLocalResponseMatchState::InvalidInput;
    u16 policy_id = 0;
};

// Action for a matched route.
enum class RouteAction : u8 {
    Static,      // respond with fixed status (e.g., 200 OK, 404)
    Proxy,       // forward to upstream target
    JitHandler,  // invoke JIT-compiled handler, may yield for I/O/timer
};

using IPv4AddressBits = u32;  // RUT_32BIT: PROTOCOL Packed IPv4 address and mask bits.

// Upstream target — one named backend that may resolve to several
// address:port endpoints. Each forward site selects its load-balancing policy;
// a single-endpoint upstream is just addr_count == 1.
struct UpstreamTarget {
    using NativeUpstreamSize = u32;  // RUT_32BIT: ABI Serialized native upstream sizes.

    static constexpr u32 kMaxUpstreamNameLen = 32;
    static constexpr NativeUpstreamSize kMaxBackends =
        kMaxStaticBackends;  // endpoints per upstream (LB pool)

    struct sockaddr_in addrs[kMaxBackends];
    NativeUpstreamSize addr_count;
    // Nonempty only for a native artifact awaiting cold-start DNS resolution.
    char dns_host[254]{};
    u16 dns_port = 0;
    u16 weights[kMaxBackends]{1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1};
    // Short name for logging/debugging (e.g., "api-v1")
    char name[kMaxUpstreamNameLen];
    NativeUpstreamSize name_len;
    // Max concurrent in-flight proxied requests to this backend (0 = unlimited).
    // Enforced cluster-wide via the shared UpstreamConcurrency gauge; over the
    // cap the runtime answers 503 before connecting.
    NativeUpstreamSize max_inflight = 0;
    BackendMask failover_mask = BackendMask::none();
    u8 minimum_healthy_weight_percent = 0;
    u8 connect_attempts = 3;

    u8 connect_timeout_seconds = 0;  // 0 retains the global timeout.
    u8 response_header_timeout_seconds = 0;
    u8 response_body_idle_timeout_seconds = 0;
    u8 write_timeout_seconds = 0;

    // Active HTTP health-check config. hc_enabled gates the rest; hc_path is the probe
    // path (NOT NUL-terminated; use hc_path_len), hc_interval_ms the probe
    // period, hc_expected_status the status that marks a backend healthy.
    UpstreamTlsSpec tls{};
    bool http2 = false;
    bool hc_enabled = false;
    char hc_host[261]{};
    char hc_https_sni[254]{};
    NativeUpstreamSize hc_https_sni_len = 0;
    ActiveHealthHeaders hc_headers{};
    NativeUpstreamSize hc_host_len = 0;
    char hc_path[64];
    NativeUpstreamSize hc_path_len = 0;
    u32 hc_interval_ms = 0;
    u32 hc_unhealthy_interval_ms = 0;
    u8 hc_concurrency = 0;  // 0 retains the existing scheduling behavior
    u16 hc_expected_status = 200;
    ActiveHealthStatuses hc_healthy_statuses{};
    ActiveHealthStatuses hc_unhealthy_statuses{};
    ActiveHealthThresholds hc_thresholds{};
    PassiveHealthPolicy passive_health{};
    u8 hc_require_initial_success = 0;
    ActiveHealthType hc_type = ActiveHealthType::Http;
    u32 hc_timeout_ms = 0;  // 0 inherits the host loop upstream timeout

    bool failover_valid() const {
        if (failover_mask.empty()) return true;
        BackendCount count;
        if (!count.try_set(addr_count) || count.value() == 0 ||
            !(failover_mask & ~backend_low_mask(count)).empty())
            return false;
        for (::safecpp::range_int<0> i; i < count.value(); ++i)
            for (::safecpp::range_int<0> j; j < i.value(); ++j)
                if (addrs[i.index()].sin_addr.s_addr == addrs[j.index()].sin_addr.s_addr &&
                    addrs[i.index()].sin_port == addrs[j.index()].sin_port)
                    return false;
        bool regular = false, backup = false;
        for (::safecpp::range_int<0> i; i < count.value(); ++i) {
            BackendSlot slot;
            if (!slot.try_set(i.value()) || weights[slot.index()] == 0) continue;
            if (!(failover_mask & backend_bit(slot)).empty())
                backup = true;
            else
                regular = true;
        }
        return regular && backup;
    }

    void set_name(const char* n) {
        constexpr i64 kCapacity = kMaxUpstreamNameLen;
        range_int<0, kCapacity> len;
        while (n[len.index()] && len < kCapacity - 1) {
            name[len.index()] = n[len.index()];
            ++len;
        }
        name[len.index()] = '\0';
        if (!len.to(&name_len)) name_len = 0;
    }

    // Append a backend endpoint from IP (host order) + port (host order).
    // Returns false if the backend list is full.
    [[nodiscard]] bool add_addr(IPv4AddressBits ip, u16 port) {
        range_int<0, kMaxBackends> slot;
        if (!slot.try_set(addr_count)) return false;
        slot.at(weights) = 1;
        struct sockaddr_in& a = slot.at(addrs);
        memset(&a, 0, sizeof(a));
        a.sin_family = AF_INET;
        a.sin_addr.s_addr = htonl(ip);
        a.sin_port = htons(port);
        addr_count = (slot + range_constant<1>()).to<NativeUpstreamSize>();
        return true;
    }

    // Reset to a single backend endpoint (clears any existing list).
    void set_addr(IPv4AddressBits ip, u16 port) {
        addr_count = 0;
        [[maybe_unused]] const bool installed = add_addr(ip, port);
    }
};

// Single route entry: matches method + path prefix → action.
struct RouteEntry {
    using NativeRouteSize = u32;  // RUT_32BIT: ABI Serialized native RouteEntry lengths and limits.
    using NativeWsPolicyCount = u32;  // RUT_32BIT: ABI Serialized native RouteEntry layout.

    static constexpr u32 kMaxPathLen = 128;

    char host[254]{};
    u16 host_len = 0;

    // Match criteria
    char path[kMaxPathLen];  // path prefix (e.g., "/api/v1/")
    NativeRouteSize path_len;
    u8 method;  // route method key: 0 = any, 1..9 = full HTTP method

    // Action
    RouteAction action;
    u16 upstream_id;                // Proxy target or the fixed WebSocket JIT forward target
    u16 status_code;                // status code (if action == Static, e.g., 200, 404)
    jit::HandlerFn fn = nullptr;    // JIT-compiled handler (if action == JitHandler)
    u8 needs_jwe = 0;               // serialized native feature requirement (0/1)
    u8 forward_post_to_put = 0;     // serialized native POST-to-PUT flag (0/1)
    u8 needs_password_gateway = 0;  // serialized native feature requirement (0/1)
    bool needs_req_body = false;    // JIT handler reads req.body and needs the full body buffered
    bool h2_buffer_forward_body = false;  // explicit owned/general target profiles only
    // Per-route rate limit (fixed window). Empty rule set = unlimited. Each rule
    // allows `max` requests per `window_sec` metered by its own key (IP / header
    // / query / cookie / param tuple; empty key = per-client-IP). A request must
    // pass every rule, so stacked rules (one per @rateLimit) give different caps
    // per dimension — e.g. anonymous per-IP plus a higher per-API-key cap.
    RateLimitRuleSet rate_limit{};
    // Stable semantic namespaces for the route's rate-limit rules. These are
    // rebuilt from the route declaration and complete rule policy after route
    // construction; they deliberately do not contain route_idx or rule ordinal.
    u64 rate_limit_ids[kMaxRateLimitRules]{};
    // Per-route client-send byte rate (bytes/sec, 0 = unlimited). The runtime
    // paces the response so it isn't sent faster than this.
    u32 throttle_down_bps = 0;
    NativeRouteSize request_body_limit = 0;
    u32 http_cache_ttl = 0;
    RouteCompressConfig compress{};
    // WebSocket TERMINATE mode (Proxy or guarded JIT routes). When `ws_terminate` is set, a 101
    // upgrade enters frame-inspection mode instead of the raw passthrough tunnel: each
    // reassembled message is handed to `ws_frame_handler` (forward/drop/close), bounded by
    // `ws_max_message_size`. Off (default) keeps the passthrough behavior.
    bool ws_terminate = false;
    WsMessageHandlerFn ws_frame_handler = nullptr;
    WsMessageHandlerFn ws_open_handler = nullptr;
    WsMessageHandlerFn ws_close_handler = nullptr;
    NativeRouteSize ws_max_message_size = 0;
    Str ws_subprotocol{};  // empty = optional negotiation; otherwise required exact token
    // RFC 6455 status the handler's `message.close(code)` verdict puts on the wire (1000 default).
    WsClosePolicy ws_close_policies[kWsMaxClosePolicies]{};
    NativeWsPolicyCount ws_close_policy_count = 0;
    Str ws_close_reason{};
    u16 ws_close_code = 1000;
    WsTextRewrite ws_forward_texts[kWsMaxForwardTexts]{};
    NativeWsPolicyCount ws_forward_text_count = 0;
    WsTextRewrite ws_forward_text{};  // immutable replacement for ForwardText verdicts
    // Nonzero only for the bounded static direct-forward timeout preflight.
    // Resolves through the same pinned RouteConfig as this RouteEntry.
    ForwardPreflightMode forward_preflight_mode = ForwardPreflightMode::None;
    u16 preflight_forward_policy_bundle_id = 0;
};

[[nodiscard]] inline bool forward_post_to_put_route_valid(const RouteEntry& route) {
    if (route.forward_post_to_put == 0) return true;
    return route.forward_post_to_put == 1 && route.action == RouteAction::JitHandler &&
           route.method == kRouteMethodPost && !route.needs_jwe && !route.needs_req_body &&
           !route.h2_buffer_forward_body && !route.needs_password_gateway && !route.ws_terminate &&
           route.forward_preflight_mode == ForwardPreflightMode::None &&
           route.preflight_forward_policy_bundle_id == 0 && route.rate_limit.count == 0 &&
           route.throttle_down_bps == 0 && route.request_body_limit == 0 &&
           route.http_cache_ttl == 0 && !route.compress.enabled();
}

[[nodiscard]] inline u64 rate_limit_id_mix(u64 hash, const void* data, i64 len) {
    const auto* bytes = static_cast<const u8*>(data);
    ModularBits<u64> mixed{hash};
    for (::safecpp::range_int<0> i; i < len; ++i) {
        mixed ^= ModularBits<u64>{bytes[i.index()]};
        mixed *= ModularBits<u64>{1099511628211ull};
    }
    return mixed.bits();
}

using RateLimitHashWord = u32;  // RUT_32BIT: ABI stable legacy rate-limit identity bytes.
[[nodiscard]] inline u64 rate_limit_id_mix_u32(u64 hash, RateLimitHashWord value) {
    return rate_limit_id_mix(hash, &value, sizeof(value));
}

[[nodiscard]] inline u64 rate_limit_id_mix_u64_le(u64 hash, u64 value) {
    for ([[maybe_unused]] const auto i : ::safecpp::checked_index_range<8>::constant<8>()) {
        const u8 encoded = bounded_remainder<256>(value).to<u8>();
        hash = rate_limit_id_mix(hash, &encoded, 1);
        value = shift_right_bits<8>(value);
    }
    return hash;
}

[[nodiscard]] inline bool rate_limit_nonnegative_u64(i64 value, u64* out) {
    if (out == nullptr || value < 0) return false;
    range_int<0> checked;
    if (!checked.try_set(value)) return false;
    *out = checked.to_u64();
    return true;
}

inline u8 rate_limit_header_name_lower(u8 c) {
    range_int<'A', 'Z' + 1> uppercase;
    if (uppercase.try_set(c)) return (uppercase + range_int<'a' - 'A', 'a' - 'A' + 1>{}).to<u8>();
    return c;
}

[[nodiscard]] inline bool rate_limit_rule_identity_equal(const RateLimitRule& lhs,
                                                         const RateLimitRule& rhs) {
    if (lhs.max != rhs.max || lhs.window_sec != rhs.window_sec || lhs.burst != rhs.burst ||
        lhs.scope != rhs.scope || lhs.emit_interval_us != rhs.emit_interval_us ||
        lhs.tau_us != rhs.tau_us || lhs.key.count != rhs.key.count)
        return false;
    for (::safecpp::range_int<0> i; i < range_int{lhs.key.count}.value(); ++i) {
        const auto& a = lhs.key.comps[i.index()];
        const auto& b = rhs.key.comps[i.index()];
        if (a.kind != b.kind || a.name_len != b.name_len) return false;
        for (::safecpp::range_int<0> j; j < range_int{a.name_len}.value(); ++j) {
            const u8 lhs = a.kind == RateLimitKeyKind::Header
                               ? rate_limit_header_name_lower(byte_value(a.name[j.index()]))
                               : byte_value(a.name[j.index()]);
            const u8 rhs = b.kind == RateLimitKeyKind::Header
                               ? rate_limit_header_name_lower(byte_value(b.name[j.index()]))
                               : byte_value(b.name[j.index()]);
            if (lhs != rhs) return false;
        }
    }
    return true;
}

[[nodiscard]] inline u64 rate_limit_route_id(const RouteEntry& route) {
    u64 hash = 14695981039346656037ull;
    const u8 version = 1;
    hash = rate_limit_id_mix(hash, &version, sizeof(version));
    hash = rate_limit_id_mix(hash, &route.method, sizeof(route.method));
    hash = rate_limit_id_mix_u32(hash, route.path_len);
    hash = rate_limit_id_mix(hash, route.path, route.path_len);
    if (route.host_len != 0) {
        hash = rate_limit_id_mix_u32(hash, route.host_len);
        hash = rate_limit_id_mix(hash, route.host, route.host_len);
    }
    return hash == 0 ? 1 : hash;
}

[[nodiscard]] inline u64 rate_limit_rule_id(u64 route_id,
                                            const RateLimitRule& rule,
                                            RateLimitHashWord duplicate_rank) {
    if (rule.max < 0 || rule.window_sec < 0 || rule.burst < 0) return 0;
    u64 hash = route_id;
    const bool legacy = rule.max >= 0 && rule.max <= range_constant<UINT32_MAX>().value() &&
                        rule.window_sec >= 0 &&
                        rule.window_sec <= range_constant<UINT32_MAX>().value() &&
                        rule.burst >= 0 && rule.burst <= range_constant<UINT32_MAX>().value();
    const u8 domain = legacy ? 2 : 3;
    hash = rate_limit_id_mix(hash, &domain, sizeof(domain));
    if (legacy) {
        range_int<0, __int128_t{UINT32_MAX} + 1> max;
        range_int<0, __int128_t{UINT32_MAX} + 1> window_sec;
        range_int<0, __int128_t{UINT32_MAX} + 1> burst;
        if (!max.try_set(rule.max) || !window_sec.try_set(rule.window_sec) ||
            !burst.try_set(rule.burst))
            return 0;
        hash = rate_limit_id_mix_u32(hash, max.to<u32>());
        hash = rate_limit_id_mix_u32(hash, window_sec.to<u32>());
        hash = rate_limit_id_mix_u32(hash, burst.to<u32>());
    } else {
        u64 max_u64 = 0;
        u64 window_u64 = 0;
        u64 burst_u64 = 0;
        if (!rate_limit_nonnegative_u64(rule.max, &max_u64) ||
            !rate_limit_nonnegative_u64(rule.window_sec, &window_u64) ||
            !rate_limit_nonnegative_u64(rule.burst, &burst_u64))
            return 0;
        hash = rate_limit_id_mix_u64_le(hash, max_u64);
        hash = rate_limit_id_mix_u64_le(hash, window_u64);
        hash = rate_limit_id_mix_u64_le(hash, burst_u64);
    }
    const u8 scope = std::to_underlying(rule.scope);
    hash = rate_limit_id_mix(hash, &scope, sizeof(scope));
    hash = rate_limit_id_mix(hash, &rule.emit_interval_us, sizeof(rule.emit_interval_us));
    hash = rate_limit_id_mix(hash, &rule.tau_us, sizeof(rule.tau_us));
    hash = rate_limit_id_mix(hash, &rule.key.count, sizeof(rule.key.count));
    for (::safecpp::range_int<0> i; i < range_int{rule.key.count}.value(); ++i) {
        const auto& component = rule.key.comps[i.index()];
        const u8 kind = std::to_underlying(component.kind);
        hash = rate_limit_id_mix(hash, &kind, sizeof(kind));
        hash = rate_limit_id_mix(hash, &component.name_len, sizeof(component.name_len));
        if (component.kind == RateLimitKeyKind::Header) {
            for (::safecpp::range_int<0> j; j < range_int{component.name_len}.value(); ++j) {
                const u8 c = rate_limit_header_name_lower(byte_value(component.name[j.index()]));
                hash = rate_limit_id_mix(hash, &c, sizeof(c));
            }
        } else {
            hash = rate_limit_id_mix(hash, component.name, component.name_len);
        }
    }
    hash = rate_limit_id_mix_u32(hash, duplicate_rank);
    return hash == 0 ? 1 : hash;
}

[[nodiscard]] inline bool rate_limit_route_shape_valid(const RouteEntry& route) {
    if (route.path_len >= RouteEntry::kMaxPathLen || route.rate_limit.count > kMaxRateLimitRules)
        return false;
    for (::safecpp::range_int<0> i; i < range_int{route.rate_limit.count}.value(); ++i) {
        const auto& rule = route.rate_limit.rules[i.index()];
        if (rule.scope != RateLimitScope::Shard && rule.scope != RateLimitScope::Global)
            return false;
        if (rule.max < 0 || rule.window_sec < 0 || rule.burst < 0) return false;
        if (rule.max == 0 || rule.window_sec == 0) {
            if (rule.emit_interval_us != 0 || rule.tau_us != 0) return false;
        } else {
            PositiveRateLimitValue burst;
            if (!burst.try_set(rule.burst)) return false;
            if (!rate_limit_params_representable(rule.max, rule.window_sec, rule.burst))
                return false;
            const u64 emit = rate_limit_emit_interval_us(rule.max, rule.window_sec);
            u64 expected_tolerance = 0;
            if (!rate_limit_tolerance_us(burst, emit, &expected_tolerance) ||
                rule.emit_interval_us != emit || rule.tau_us != expected_tolerance)
                return false;
        }
        if (rule.key.count > kMaxRateLimitKeyComponents) return false;
        for (::safecpp::range_int<0> j; j < range_int{rule.key.count}.value(); ++j) {
            const auto& component = rule.key.comps[j.index()];
            if (component.kind < RateLimitKeyKind::Ip || component.kind > RateLimitKeyKind::Param ||
                component.name_len > RateLimitKeyComponent::kMaxName ||
                (component.kind == RateLimitKeyKind::Ip && component.name_len != 0))
                return false;
        }
    }
    return true;
}

[[nodiscard]] inline bool rate_limit_route_ids_match(const RouteEntry& route) {
    if (!rate_limit_route_shape_valid(route)) return false;
    using RuleSlots = checked_index_range<kMaxRateLimitRules>;
    RuleSlots live;
    if (!RuleSlots::try_make(route.rate_limit.count, &live)) return false;
    u64 expected[kMaxRateLimitRules]{};
    const u64 route_id = rate_limit_route_id(route);
    for (const auto slot : live) {
        RuleSlots prefix;
        if (!RuleSlots::try_make(slot.value(), &prefix)) return false;
        const auto& rule = slot.at(route.rate_limit.rules);
        RuleSlots::count_type rank;
        for (const auto prior : prefix) {
            if (rate_limit_rule_identity_equal(prior.at(route.rate_limit.rules), rule) &&
                !rank.try_set_at_most(rank + range_constant<1>(), slot))
                return false;
        }
        slot.at(expected) = rate_limit_rule_id(route_id, rule, rank.to<RateLimitHashWord>());
    }
    RuleSlots all;
    if (!RuleSlots::try_make(kMaxRateLimitRules, &all)) return false;
    for (const auto slot : all)
        if (slot.at(route.rate_limit_ids) != slot.at(expected)) return false;
    return true;
}

// RouteConfig — immutable after construction, atomically swappable.
// Contains route entries + upstream targets. The entire config is replaced
// on hot reload (RCU pattern: new config built, atomic swap, old reclaimed).
//
// Phase 2: simple linear scan (adequate for <100 routes).
// Phase 3: radix trie from Rutlang compiler (O(path_length) lookup).
struct RouteConfigMetadata {
    static constexpr u64 kMaxRoutes = 1024;
    static constexpr u64 kMaxUpstreams = 128;
    // Response-body table. Populated at compile/config time; referenced
    // by JIT handlers via a 1-based index packed into
    // HandlerResult.upstream_id for ReturnStatus (0 = no custom body,
    // use the default status reason phrase).
    static constexpr u32 kMaxResponseBodies = 128;
    static constexpr u32 kResponseBodyPoolBytes = 8 * 1024;
    // Response-headers tables. Parallel to response_bodies but
    // independently indexed (JIT handlers pack a separate `headers_idx`
    // into HandlerResult.next_state for ReturnStatus, 0 = no custom
    // headers). All (key, value) pairs across every set share one flat
    // pool; each set is an (offset, count) slice into it. Header bytes
    // live in a single char pool so they outlive the RouteConfig's
    // RCU lifetime the same way body_pool does.
    static constexpr u32 kMaxResponseHeaderSets = 128;
    static constexpr u32 kMaxHeaderPoolEntries = 512;
    static constexpr u32 kResponseHeaderBytesPoolBytes = 8 * 1024;
    // Response-policy metadata is copied into this config-owned pool so the
    // compiler/RIR arena can be reclaimed after activation. IDs are 1-based;
    // zero is transparent forwarding.
    static constexpr u32 kMaxResponsePolicies = rut::kMaxResponsePolicies;
    static constexpr u32 kResponsePolicyBytesPoolBytes = 4 * 1024;
    static constexpr u32 kMaxForwardPolicyBundles = kMaxForwardFailurePolicies;
    static constexpr u32 kFailurePolicyBytesPoolBytes = 8 * 1024;
    static constexpr u32 kMaxRedirectPolicies = rut::kMaxRedirectPolicies;
    static constexpr u32 kRedirectPolicyBytesPoolBytes = rut::kRedirectPolicyBytes;
    static constexpr u32 kMaxStrictLocalResponsePolicies = rut::kMaxStrictLocalResponsePolicies;
    static constexpr u32 kStrictLocalResponseBytesPoolBytes =
        rut::kMaxStrictLocalResponsePolicyBytes;
    // Per-response cap for header count. Bigger than what the AST
    // permits (16) so hand-built RouteConfigs — tests, future
    // compile→config helper — have headroom, but small enough that the
    // dispatch code can materialise a stack-local KV array without
    // any risk of silent truncation. Must match the buffer size used
    // by handle_jit_outcome in callbacks_impl.h.
    static constexpr u32 kMaxHeadersPerSet = 32;
    // Firewall IPv4 rule caps. Small fixed arrays keep match checks
    // branch-predictable and allocation-free on the hot path.
    static constexpr u32 kMaxFirewallRules = 64;

    static constexpr u64 kMaxHostScopes = 128;
    RouteEntry routes[kMaxRoutes];
    u32 host_scope_count = 0;
    u32 route_count = 0;
    u64 http_cache_identity = http_cache_config_identity();
    u32 http_cache_route_count = 0;
    // Sidecar is excluded from native metadata and retained with the program.
    Rs256Policies* rs256 = nullptr;
    Es256Policies* es256 = nullptr;

    // Phase 2 dispatch — 2-way tagged union.
    //
    // Pre-add_*: caller picks ArtJit (default) or SegmentTrie via
    // use_art() / use_segment_trie(). Refused once route_count > 0
    // (the chosen state struct's already been populated, swapping
    // would leave the new state empty).
    //
    // Post-add_* for ArtJit configs: caller calls install_art_jit_fn
    // with a JIT-specialized match function (see
    // jit/art_jit_codegen.h). Until installed, ArtJit dispatch falls
    // back to scalar ART::match — slower but correct.
    //
    // For SegmentTrie configs no install step is needed; trie.match
    // runs as soon as add_* finishes populating the trie.
    enum class DispatchKind : u8 {
        ArtJit,       // ART with segment-boundary terminals, optionally JIT-specialized
        SegmentTrie,  // selected for overlapping literals and required for
                      // `:param` dynamic segments and request-time capture.
    };

    DispatchKind dispatch_kind() const { return dispatch_kind_; }

    // Caller-side dispatch picker. Must be called BEFORE the first
    // add_*. Returns false if a route has already been added (the
    // existing state would be lost on a swap).
    bool use_art() {
        if (route_count > 0) return false;
        dispatch_kind_ = DispatchKind::ArtJit;
        return true;
    }
    bool use_segment_trie() {
        if (route_count > 0) return false;
        dispatch_kind_ = DispatchKind::SegmentTrie;
        return true;
    }

    // Install a JIT-specialized match function. Caller invokes
    // jit::art_jit_specialize(engine, cfg.art_state, name) after
    // all add_* calls have populated art_state, then passes the
    // returned function pointer here. After install, RouteConfig::
    // match() calls the JIT'd function directly instead of ART's
    // scalar descent. Idempotent: replaces any previously-installed
    // pointer.
    void install_art_jit_fn(jit::ArtJitMatchFn fn) { art_jit_fn_ = fn; }

    // Segment-aware radix trie. Populated by add_* when dispatch_kind_
    // == SegmentTrie. ~384 KiB inline (TrieNode uses constant-size flat index
    // linked lists, decoupled from kMaxRoutes).
    RouteTrie trie;
    static_assert(sizeof(void*) != 8 || sizeof(TrieNode) <= 48,
                  "TrieNode must remain O(1) and decoupled from RouteConfig::kMaxRoutes");

    // Adaptive Radix Tree — segment-prefix matching with adaptive node
    // sizing (Node4/16/48/256). ~35 KB inline at the current pool
    // caps — see route_art.h's pool-cap comment for the breakdown.
    // Populated by add_*
    // when dispatch_kind_ == ArtJit. After population, caller can
    // JIT-specialize match() via install_art_jit_fn for a ~5x
    // speedup on saas-shaped configs (PR #50 round 2 bench).
    ArtTrie art_state{ArtMatchMode::SegmentPrefix};

    using NativeMetadataSize = u32;  // RUT_32BIT: ABI Serialized native route table sizes.
    UpstreamTarget upstreams[kMaxUpstreams];
    NativeMetadataSize upstream_count = 0;

    // Background periodic tasks: `timer name, every: D {...}`. Each holds the
    // compiled handler + interval; the shard event loop fires them on schedule
    // (they are not matched against requests). Automatic and manual instances
    // invoke these callbacks locally on their owning shard.
    static constexpr u32 kMaxTimers = 16;
    using NativeTimerInterval = u32;  // RUT_32BIT: ABI Serialized timer interval.
    using NativeTimerShard = i32;     // RUT_32BIT: ABI Serialized timer shard selector.
    struct TimerEntry {
        char name[32];
        NativeMetadataSize name_len = 0;
        jit::HandlerFn fn = nullptr;
        // Zero registers a manual callback without an automatic deadline.
        NativeTimerInterval interval_ms = 0;
        bool one_shot = false;
        // `shard: N` — fire on that shard only; -1 = every shard (default).
        NativeTimerShard shard = -1;
    };
    TimerEntry timers[kMaxTimers];
    NativeMetadataSize timer_count = 0;
    i64 timer_generation = 0;  // Identity of this immutable timer table.

    // A shard-pinned timer whose selector is >= the configured shard count can
    // never fire (fire_due_timers only matches selector == shard_id). Called at
    // startup so a dead singleton fails fast instead of serving silently.
    // Returns the offending timer index, or -1 if all selectors are in range.
    i32 first_out_of_range_timer_shard(u32 shard_count) const {
        const u32 n = timer_count < kMaxTimers ? timer_count : kMaxTimers;
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < n; ++i) {
            if (timers[i.index()].shard >= 0 && range_int{timers[i.index()].shard} >= shard_count) {
                range_int<0, kMaxTimers> index;
                return index.try_set(i.to<unsigned>()) ? index.to<int>() : -1;
            }
        }
        return -1;
    }

    // Cache<K, i64> instance descriptors from top-level `let x = Cache<IP,
    // i64>(capacity: N)` declarations (docs/language-card.md, Cache section). Declarative
    // only — the per-shard slot tables live in thread_local storage inside
    // the cache helpers; the loader publishes these descriptors to the
    // process CacheRegistry when the config is activated.
    static constexpr u32 kMaxCacheInstances = 8;
    static constexpr u64 kMaxCacheCapacity = 1ull << 22u;
    struct CacheInstanceEntry {
        char name[32];
        NativeMetadataSize name_len = 0;
        NativeMetadataSize capacity = 0;
    };
    CacheInstanceEntry cache_instances[kMaxCacheInstances];
    NativeMetadataSize cache_instance_count = 0;

    // Hash<K, i64> strict non-evicting per-shard table descriptors.
    static constexpr i64 kMaxHashInstances = 8;
    static constexpr u64 kMaxHashCapacity = 0x200000ull;  // 2M entries
    static constexpr u64 kMaxHashKeyBytes = 4096ull;
    struct HashInstanceEntry {
        char name[32];
        NativeMetadataSize name_len = 0;
        NativeMetadataSize capacity = 0;
        NativeMetadataSize max_key_bytes = 0;
        u8 key_kind = 0;  // 0=IP, 1=I64, 2=Str
    };
    HashInstanceEntry hash_instances[kMaxHashInstances];
    NativeMetadataSize hash_instance_count = 0;

    // Gauge exact indexed per-shard concurrency counter descriptors.
    static constexpr i64 kMaxGaugeInstances = 8;
    static constexpr u64 kMaxGaugeCapacity = 65536ull;
    struct GaugeInstanceEntry {
        char name[32];
        NativeMetadataSize name_len = 0;
        NativeMetadataSize capacity = 0;
    };
    GaugeInstanceEntry gauge_instances[kMaxGaugeInstances];
    NativeMetadataSize gauge_instance_count = 0;

    // Set<IP> / Set<CIDR> exact IPv4 LPM trie descriptors.
    static constexpr i64 kMaxSetInstances = 8;
    static constexpr u64 kMaxSetCapacity = 262144ull;
    struct SetInstanceEntry {
        char name[32];
        NativeMetadataSize name_len = 0;
        NativeMetadataSize capacity = 0;
        u8 kind = 0;  // 0=IP, 1=Cidr
    };
    SetInstanceEntry set_instances[kMaxSetInstances];
    NativeMetadataSize set_instance_count = 0;

    // Firewall rules support source IPv4 exact, CIDR, inclusive range, and
    // source-port checks. IP values are packed host-order u32:
    //   ip = (a << 24) | (b << 16) | (c << 8) | d  for a.b.c.d
    // Connection.peer_addr is stored in network byte order; firewall_allows_peer
    // converts it once to the packed host-order representation before evaluation.
    // Evaluation order:
    //   1) deny exact IP / CIDR / range / port (any hit => reject)
    //   2) allow exact IP / CIDR / range / port (if any allow rules exist:
    //      require at least one hit)
    //   3) default allow/deny policy (applies only when allow tables are empty)
    IPv4AddressBits firewall_allow_ips[kMaxFirewallRules]{};
    IPv4AddressBits firewall_deny_ips[kMaxFirewallRules]{};
    u16 firewall_allow_ports[kMaxFirewallRules]{};
    u16 firewall_deny_ports[kMaxFirewallRules]{};
    struct FirewallCidrRule {
        IPv4AddressBits net_addr;
        IPv4AddressBits mask;
    };
    struct FirewallRangeRule {
        IPv4AddressBits start_ip;
        IPv4AddressBits end_ip;
    };
    enum class FirewallDecision : u8 {
        AllowedDefault = 0,
        AllowedByIp = 1,
        AllowedByCidr = 2,
        AllowedByPort = 3,
        AllowedByRange = 4,
        DeniedByIp = 5,
        DeniedByCidr = 6,
        DeniedByPort = 7,
        DeniedByRange = 8,
        DeniedByMissingAllowMatch = 9,
    };
    static bool firewall_decision_is_allow(FirewallDecision d) {
        switch (d) {
            case FirewallDecision::AllowedDefault:
            case FirewallDecision::AllowedByIp:
            case FirewallDecision::AllowedByCidr:
            case FirewallDecision::AllowedByPort:
            case FirewallDecision::AllowedByRange:
                return true;
            case FirewallDecision::DeniedByIp:
            case FirewallDecision::DeniedByCidr:
            case FirewallDecision::DeniedByPort:
            case FirewallDecision::DeniedByRange:
            case FirewallDecision::DeniedByMissingAllowMatch:
                return false;
        }
        return false;
    }
    static bool firewall_decision_is_deny(FirewallDecision d) {
        return !firewall_decision_is_allow(d);
    }
    static const char* firewall_decision_name(FirewallDecision d) {
        switch (d) {
            case FirewallDecision::AllowedDefault:
                return "allowed_default";
            case FirewallDecision::AllowedByIp:
                return "allowed_by_ip";
            case FirewallDecision::AllowedByCidr:
                return "allowed_by_cidr";
            case FirewallDecision::AllowedByPort:
                return "allowed_by_port";
            case FirewallDecision::AllowedByRange:
                return "allowed_by_range";
            case FirewallDecision::DeniedByIp:
                return "denied_by_ip";
            case FirewallDecision::DeniedByCidr:
                return "denied_by_cidr";
            case FirewallDecision::DeniedByPort:
                return "denied_by_port";
            case FirewallDecision::DeniedByRange:
                return "denied_by_range";
            case FirewallDecision::DeniedByMissingAllowMatch:
                return "denied_by_missing_allow_match";
        }
        return "unknown";
    }
    FirewallCidrRule firewall_allow_cidrs[kMaxFirewallRules]{};
    FirewallCidrRule firewall_deny_cidrs[kMaxFirewallRules]{};
    FirewallRangeRule firewall_allow_ranges[kMaxFirewallRules]{};
    FirewallRangeRule firewall_deny_ranges[kMaxFirewallRules]{};
    using NativeFirewallCount = u32;  // RUT_32BIT: ABI serialized native route metadata.
    NativeFirewallCount firewall_allow_count = 0;
    NativeFirewallCount firewall_deny_count = 0;
    NativeFirewallCount firewall_allow_cidr_count = 0;
    NativeFirewallCount firewall_deny_cidr_count = 0;
    NativeFirewallCount firewall_allow_range_count = 0;
    NativeFirewallCount firewall_deny_range_count = 0;
    NativeFirewallCount firewall_allow_port_count = 0;
    NativeFirewallCount firewall_deny_port_count = 0;
    bool firewall_default_allow = true;

    // Reject route paths that aren't in origin-form. Required by the
    // segment trie (which would otherwise silently mismatch malformed
    // configs); the linear-scan default tolerates any string but
    // applying the same gate uniformly keeps add_* semantics
    // consistent across dispatch choices.
    //   - Must be non-null, non-empty, and start with '/'. An empty
    //     string and "api" without a leading slash are rejected
    //     rather than implicitly normalized — the trie's root and
    //     "/api" terminal would otherwise collide silently.
    //   - Must not contain '?' or '#': those mark query/fragment in a
    //     URI and routing doesn't match on them. RouteTrie::match()
    //     strips them from incoming requests.
    //   - Must terminate within kMaxPathLen.
    // Body entries point into body_pool; pool is a bump-allocated char
    // buffer so body bytes live alongside the config and get reclaimed
    // with it during RCU swap.
    struct ResponseBody {
        const char* data;
        NativeMetadataSize len;
        // Sealed memfd holding the same bytes, stored as fd + 1 (0 = none, so
        // zeroed configs never name fd 0). Set by the loader for large bodies
        // so plaintext responses can sendfile() them instead of copying.
        u32 file_ref = 0;
        [[nodiscard]] int file_fd() const {
            range_int<1, __int128_t{INT32_MAX} + 2> encoded;
            if (!encoded.try_set(file_ref)) return -1;
            return (encoded - range_constant<1>()).to<int>();
        }
    };
    ResponseBody response_bodies[kMaxResponseBodies];
    using NativeResponseBodyCount = u32;  // RUT_32BIT: ABI Native route metadata layout.
    NativeResponseBodyCount response_body_count = 0;

    [[nodiscard]] range_int<-1, kMaxRoutes> route_ordinal_of(const RouteEntry* entry) const {
        if (entry == nullptr) return range_constant<-1>();
        const i64 count = range_int{route_count}.value();
        constexpr i64 kLimit = range_constant<kMaxRoutes>().value();
        for (::safecpp::range_int<0> i; i < count && i < kLimit; ++i) {
            range_int<0, kLimit> idx;
            if (!idx.try_set(i.value())) return range_constant<-1>();
            if (&routes[idx.index()] == entry) return idx;
        }
        return range_constant<-1>();
    }

    [[nodiscard]] i64 route_index_of(const RouteEntry* entry) const {
        return route_ordinal_of(entry).value();
    }

    [[nodiscard]] i64 route_ref_of(const RouteEntry* entry) const {
        return (route_ordinal_of(entry) + range_constant<1>()).value();
    }

    [[nodiscard]] const RouteEntry* route_at(i64 index) const {
        const i64 count = range_int{route_count}.value();
        constexpr i64 kLimit = range_constant<kMaxRoutes>().value();
        range_int<0, kLimit> idx;
        if (index < 0 || index >= count || !idx.try_set(index)) return nullptr;
        return &routes[idx.index()];
    }

    [[nodiscard]] const RouteEntry* route_from_ref(i64 reference) const {
        range_int<1, kI64ExclusiveEnd> ref;
        if (!ref.try_set(reference)) return nullptr;
        return route_at((ref - range_constant<1>()).value());
    }

    [[nodiscard]] range_int<-1, kMaxResponseBodies> response_body_ordinal_of(const u8* body) const {
        if (body == nullptr) return range_constant<-1>();
        const i64 count = range_int{response_body_count}.value();
        constexpr i64 kLimit = range_constant<kMaxResponseBodies>().value();
        for (::safecpp::range_int<0> i; i < count && i < kLimit; ++i) {
            range_int<0, kLimit> idx;
            if (!idx.try_set(i.value())) return range_constant<-1>();
            if (reinterpret_cast<const u8*>(response_bodies[idx.index()].data) == body) return idx;
        }
        return range_constant<-1>();
    }

    [[nodiscard]] i64 response_body_index_of(const u8* body) const {
        return response_body_ordinal_of(body).value();
    }

    [[nodiscard]] i64 response_body_ref_of(const u8* body) const {
        return (response_body_ordinal_of(body) + range_constant<1>()).value();
    }

    [[nodiscard]] const u8* response_body_at(i64 index) const {
        const i64 count = range_int{response_body_count}.value();
        constexpr i64 kLimit = range_constant<kMaxResponseBodies>().value();
        range_int<0, kLimit> idx;
        if (index < 0 || index >= count || !idx.try_set(index)) return nullptr;
        return reinterpret_cast<const u8*>(response_bodies[idx.index()].data);
    }
    [[nodiscard]] const u8* response_body_from_ref(i64 reference) const {
        range_int<1, kI64ExclusiveEnd> ref;
        if (!ref.try_set(reference)) return nullptr;
        return response_body_at((ref - range_constant<1>()).value());
    }
    char body_pool[kResponseBodyPoolBytes];
    NativeMetadataSize body_pool_used = 0;

    // Header entries point into header_bytes_pool; the pool is a
    // bump-allocated char buffer shared by all keys and values. Each
    // pair-entry lives in header_keys[] / header_values[] with pointers
    // into the bytes pool; each response's header set is a slice of
    // those arrays described by HeaderSetRef.
    struct HeaderEntry {
        const char* data;
        NativeMetadataSize len;
    };
    struct HeaderSetRef {
        u16 offset;  // into header_keys / header_values
        u16 count;
    };
    HeaderEntry header_keys[kMaxHeaderPoolEntries];
    HeaderEntry header_values[kMaxHeaderPoolEntries];
    NativeMetadataSize header_pool_used = 0;
    HeaderSetRef response_header_sets[kMaxResponseHeaderSets];
    NativeMetadataSize response_header_set_count = 0;
    char header_bytes_pool[kResponseHeaderBytesPoolBytes];
    NativeMetadataSize header_bytes_pool_used = 0;
    ForwardResponsePolicySpec response_policies[kMaxResponsePolicies]{};
    NativeMetadataSize response_policy_count = 0;
    char response_policy_bytes[kResponsePolicyBytesPoolBytes];
    NativeMetadataSize response_policy_bytes_used = 0;
    ForwardFailurePolicySpec failure_policies[kMaxForwardFailurePolicies]{};
    NativeMetadataSize failure_policy_count = 0;
    char failure_policy_bytes[kFailurePolicyBytesPoolBytes];
    NativeMetadataSize failure_policy_bytes_used = 0;
    ForwardPolicyBundle policy_bundles[kMaxForwardPolicyBundles]{};
    NativeMetadataSize policy_bundle_count = 0;
    ForwardTargetTransformSpec target_transforms[kMaxForwardTargetTransforms]{};
    NativeMetadataSize target_transform_count = 0;
    char target_transform_bytes[kForwardTargetTransformBytes];
    NativeMetadataSize target_transform_bytes_used = 0;
    RedirectPolicySpec redirect_policies[kMaxRedirectPolicies]{};
    NativeMetadataSize redirect_policy_count = 0;
    char redirect_policy_bytes[kRedirectPolicyBytesPoolBytes];
    NativeMetadataSize redirect_policy_bytes_used = 0;
    StrictLocalResponsePolicySpec strict_local_response_policies[kMaxStrictLocalResponsePolicies]{};
    NativeMetadataSize strict_local_response_policy_count = 0;
    // Concrete-method responses selected before exact/prefix/unmatched routing.
    // Slot zero (ANY) is reserved and must remain neutral.
    u16 pre_route_policy_ids[kStrictLocalResponseMethodSlots]{};
    u16 unmatched_policy_ids[kStrictLocalResponseMethodSlots]{};
    ExactStrictLocalResponseBinding
        exact_strict_local_response_bindings[kMaxExactStrictLocalResponseBindings]{};
    NativeMetadataSize exact_strict_local_response_binding_count = 0;
    char strict_local_response_bytes[kStrictLocalResponseBytesPoolBytes];
    NativeMetadataSize strict_local_response_bytes_used = 0;
    Str rs256_configurations[Rs256Policies::kMaxPolicies]{};
    NativeMetadataSize rs256_configuration_count = 0;
    char rs256_configuration_bytes[Rs256Policy::kMaxText * Rs256Policies::kMaxPolicies]{};
    NativeMetadataSize rs256_configuration_bytes_used = 0;

    Str es256_configurations[Es256Policies::kMaxPolicies]{};
    NativeMetadataSize es256_configuration_count = 0;
    char es256_configuration_bytes[Es256Policy::kMaxText * Es256Policies::kMaxPolicies]{};
    NativeMetadataSize es256_configuration_bytes_used = 0;

    // Optional non-owning dynamic endpoint table bound to this RouteConfig so
    // upstream IDs are never resolved across unrelated configuration reloads.
    const EndpointTableStore* endpoint_table_store = nullptr;

protected:
    // Tagged-union discriminator. Default is ArtJit since most
    // configs land there post-#41 picker reduction; tests and
    // tooling that call use_segment_trie() before add_* swap
    // explicitly. ArtJit before install_art_jit_fn falls back to
    // scalar ArtTrie::match — slower but always correct.
    DispatchKind dispatch_kind_ = DispatchKind::ArtJit;

    // JIT'd match function pointer (used when dispatch_kind_ ==
    // ArtJit and install_art_jit_fn has been called). nullptr means
    // use scalar fallback.
    jit::ArtJitMatchFn art_jit_fn_ = nullptr;
};
static_assert(__is_trivially_copyable(RouteConfigMetadata),
              "RouteConfigMetadata must stay trivially copyable for transactional snapshots");

struct RouteConfig : RouteConfigMetadata {
    // Non-copyable: the embedded `trie` stores non-owning Str views
    // pointing into routes[].path. A by-value copy would leave the
    // copy's trie referencing the original's path buffers — a use-
    // after-free as soon as the original is modified or destroyed.
    // RouteConfig is published via `const RouteConfig*` for RCU swap;
    // there's no production codepath that needs to copy one.
    RouteConfig() = default;
    RouteConfig(const RouteConfig&) = delete;
    [[nodiscard]] RouteConfig& operator=(const RouteConfig&) = delete;

    struct HostScope {
        char name[254]{};
        u16 length = 0;
        struct Art : ArtTrie {
            Art() : ArtTrie(ArtMatchMode::SegmentPrefix) {}
        };
        MappedArray<Art> art;
        MappedArray<RouteTrie> segments;
    };

    [[nodiscard]] RouteConfigMetadata& metadata() noexcept { return *this; }
    [[nodiscard]] const RouteConfigMetadata& metadata() const noexcept { return *this; }

    [[nodiscard]] static bool is_routable_path(const char* path);
    [[nodiscard]] bool add_timer(const char* name,
                                 i64 name_len,
                                 NativeTimerInterval interval_ms,
                                 jit::HandlerFn fn,
                                 NativeTimerShard shard = -1,
                                 bool one_shot = false);
    [[nodiscard]] bool refresh_timer_generation();
    [[nodiscard]] bool add_cache_instance(const char* name, i64 name_len, i64 capacity);
    [[nodiscard]] bool add_hash_instance(
        const char* name, i64 name_len, u8 key_kind, i64 capacity, i64 max_key_bytes);
    [[nodiscard]] bool add_gauge_instance(const char* name, i64 name_len, i64 capacity);
    [[nodiscard]] bool add_set_instance(const char* name, i64 name_len, u8 kind, i64 capacity);
    [[nodiscard]] bool add_rs256_configuration(Str value);
    [[nodiscard]] bool add_es256_configuration(Str value);
    bool activate_rs256(u32 shard) const {
        return rs256_configuration_count == 0 || (rs256 && rs256->activate(shard));
    }
    bool activate_es256(u32 shard) const {
        return es256_configuration_count == 0 || (es256 && es256->activate(shard));
    }
    void refresh_jwks(u32 shard) const {
        if (rs256) rs256->maintain(shard);
        if (es256) es256->maintain(shard);
    }
    bool jwks_fetch_busy(u32 shard) const {
        return (rs256 && rs256->fetch_busy(shard)) || (es256 && es256->fetch_busy(shard));
    }
    void cancel_jwks(u32 shard) const {
        if (rs256) rs256->cancel(shard);
        if (es256) es256->cancel(shard);
    }

    bool has_strict_local_response_policy_inventory() const {
        return strict_local_response_policy_count != 0 || strict_local_response_bytes_used != 0;
    }

    bool has_pre_route_metadata() const {
        for (::safecpp::range_int<0> i;
             i < range_constant<kStrictLocalResponseMethodSlots>().value();
             ++i)
            if (pre_route_policy_ids[i.index()] != 0) return true;
        return false;
    }

    // This is selector metadata, not the shared policy inventory. A policy
    // pool owned solely by pre-route/exact selectors must not turn a route miss
    // into a configured unmatched response.
    bool has_unmatched_metadata() const {
        for (::safecpp::range_int<0> i;
             i < range_constant<kStrictLocalResponseMethodSlots>().value();
             ++i)
            if (unmatched_policy_ids[i.index()] != 0) return true;
        return false;
    }

    bool has_exact_strict_local_response_inventory() const {
        return exact_strict_local_response_inventory_present(
            exact_strict_local_response_bindings, exact_strict_local_response_binding_count);
    }

    // A request-time caller may only branch on normalized selector metadata
    // after the complete owned table has been validated.  In particular, do
    // not trust the public count or path_view bytes before that validation has
    // bounded the scan and admitted every enum value.
    bool has_slash_normalized_exact_strict_local_response_inventory() const {
        if (!strict_local_response_table_is_valid()) return false;
        return has_slash_normalized_exact_strict_local_response_inventory_validated();
    }

private:
    bool has_slash_normalized_exact_strict_local_response_inventory_validated() const {
        for (::safecpp::range_int<0> i;
             i < range_int{exact_strict_local_response_binding_count}.value();
             ++i)
            if (exact_strict_local_response_bindings[i.index()].path_view ==
                ExactPathView::SlashNormalized)
                return true;
        return false;
    }

public:
    bool has_non_exact_strict_local_response_inventory() const {
        return has_strict_local_response_policy_inventory() || has_pre_route_metadata() ||
               has_unmatched_metadata();
    }

    bool has_strict_local_response_table_inventory() const {
        return has_non_exact_strict_local_response_inventory() ||
               has_exact_strict_local_response_inventory();
    }

    // True when `value` lies inside the first `used` bytes of `pool` (an empty
    // value may point one past the end, as the builders' copies do).
    static bool pool_bytes_owned(const char* pool, u32 used, Str value) {
        return byte_span_within(pool, used, value.ptr, value.len.value());
    }

    bool strict_local_response_bytes_owned(Str value) const {
        return pool_bytes_owned(
            strict_local_response_bytes, strict_local_response_bytes_used, value);
    }

    // Complete runtime validation. Source policy IDs may collapse under stable
    // semantic dedup during installation, so runtime ownership requires every
    // owned policy to be referenced at least once (rather than exactly once).
    // Validate counts/mappings before indexing, then require every byte view
    // and exact path to live inside this RouteConfig.
    bool strict_local_response_table_is_valid() const {
        range_int<0, __int128_t{kMaxExactStrictLocalResponseBindings} + 1> exact_count;
        if (strict_local_response_policy_count > kMaxStrictLocalResponsePolicies ||
            strict_local_response_bytes_used > kStrictLocalResponseBytesPoolBytes ||
            !exact_count.try_set(exact_strict_local_response_binding_count))
            return false;
        if (!exact_strict_local_response_binding_range_is_neutral(
                exact_strict_local_response_bindings + exact_count.value(),
                (range_constant<kMaxExactStrictLocalResponseBindings>() - exact_count).value()))
            return false;
        bool referenced[kMaxStrictLocalResponsePolicies]{};
        for (::safecpp::range_int<0> i; i < range_int{strict_local_response_policy_count}.value();
             ++i) {
            const auto& policy = strict_local_response_policies[i.index()];
            if (!strict_local_response_bytes_owned(policy.reason) ||
                !strict_local_response_bytes_owned(policy.content_type) ||
                !strict_local_response_bytes_owned(policy.server) ||
                !strict_local_response_bytes_owned(policy.body))
                return false;
            if (!strict_local_response_policy_spec_valid_for_internal_propagation(policy))
                return false;
            for (::safecpp::range_int<0> prior; prior < i.value(); ++prior)
                if (strict_local_response_policy_spec_equal(
                        strict_local_response_policies[prior.index()], policy))
                    return false;
        }
        if (pre_route_policy_ids[kRouteMethodAny] != 0) return false;
        for (::safecpp::range_int<1> slot;
             slot < range_constant<kStrictLocalResponseMethodSlots>().value();
             ++slot) {
            const u16 id = pre_route_policy_ids[slot.index()];
            if (id == 0) continue;
            if (id > strict_local_response_policy_count) return false;
            if (slot == range_constant<kRouteMethodHead>().value() &&
                strict_local_response_policies[::rut::one_based_index(id)].head_mode !=
                    StrictLocalResponseHeadMode::SuppressBody)
                return false;
            referenced[::rut::one_based_index(id)] = true;
        }
        for (::safecpp::range_int<0> slot;
             slot < range_constant<kStrictLocalResponseMethodSlots>().value();
             ++slot) {
            const u16 id = unmatched_policy_ids[slot.index()];
            if (id == 0) continue;
            if (id > strict_local_response_policy_count) return false;
            referenced[::rut::one_based_index(id)] = true;
        }
        const u16 any_id = unmatched_policy_ids[kRouteMethodAny];
        if (any_id != 0 &&
            strict_local_response_policies[::rut::one_based_index(any_id)].head_mode !=
                StrictLocalResponseHeadMode::SuppressBody)
            return false;
        const u16 head_id = unmatched_policy_ids[kRouteMethodHead];
        if (head_id != 0 &&
            strict_local_response_policies[::rut::one_based_index(head_id)].head_mode !=
                StrictLocalResponseHeadMode::SuppressBody)
            return false;
        for (::safecpp::range_int<0> i; i < exact_count.value(); ++i) {
            const auto& binding = exact_strict_local_response_bindings[i.index()];
            if (!exact_strict_local_response_binding_shape_valid(binding) ||
                binding.policy_id > strict_local_response_policy_count)
                return false;
            const u32 slot = route_method_slot_from_key(binding.method);
            if (slot == kRouteMethodSlotInvalid) return false;
            if ((slot == kRouteMethodAny || slot == kRouteMethodHead) &&
                strict_local_response_policies[::rut::one_based_index(binding.policy_id)]
                        .head_mode != StrictLocalResponseHeadMode::SuppressBody)
                return false;
            for (::safecpp::range_int<0> prior; prior < i.value(); ++prior) {
                const auto& other = exact_strict_local_response_bindings[prior.index()];
                if (binding.method == other.method && binding.path_view == other.path_view &&
                    binding.path_len == other.path_len &&
                    __builtin_memcmp(binding.path, other.path, binding.path_len) == 0)
                    return false;
            }
            referenced[::rut::one_based_index(binding.policy_id)] = true;
        }
        for (::safecpp::range_int<0> i; i < range_int{strict_local_response_policy_count}.value();
             ++i)
            if (!referenced[i.index()]) return false;
        return true;
    }

    // Internal synchronous-use view. Public lookups still deep-validate every
    // call. This object must not cross a callback, yield, or configuration
    // mutation; create a fresh view after each such boundary.
    class StrictLocalResponseView {
        friend struct RouteConfig;
        PinnedConfigSlot config_;
        explicit StrictLocalResponseView(const RouteConfig* config)
            : config_{nullptr,
                      config && config->strict_local_response_table_is_valid() ? config : nullptr} {
        }

    public:
        StrictLocalResponseView(const StrictLocalResponseView&) = delete;
        StrictLocalResponseView& operator=(const StrictLocalResponseView&) = delete;
        [[nodiscard]] bool valid_for(const RouteConfig* config) const {
            return config_.config_ptr() != nullptr && config_.config_ptr() == config;
        }
        [[nodiscard]] u16 pre_route_policy_id(u8 method) const {
            const RouteConfig* cfg = config_.config_ptr();
            return cfg ? cfg->pre_route_policy_id_validated(method) : 0;
        }
        [[nodiscard]] bool has_slash_normalized_exact_strict_local_response_inventory() const {
            const RouteConfig* cfg = config_.config_ptr();
            return cfg &&
                   cfg->has_slash_normalized_exact_strict_local_response_inventory_validated();
        }
        [[nodiscard]] u16 match_exact_strict_local_response(Str target, u8 method) const {
            const RouteConfig* cfg = config_.config_ptr();
            return cfg ? cfg->match_exact_strict_local_response_validated(target, method) : 0;
        }
        [[nodiscard]] ExactStrictLocalResponseMatchResult match_exact_strict_local_response_views(
            Str raw, Str normalized, u8 method) const {
            const RouteConfig* cfg = config_.config_ptr();
            return cfg ? cfg->match_exact_strict_local_response_views_validated(
                             raw, normalized, method)
                       : ExactStrictLocalResponseMatchResult{};
        }
    };

    StrictLocalResponseView strict_local_response_view() const {
        return StrictLocalResponseView(this);
    }

    static StrictLocalResponseView strict_local_response_view(const RouteConfig* config) {
        return StrictLocalResponseView(config);
    }

    bool unmatched_policy_table_is_valid() const {
        return !has_pre_route_metadata() && !has_exact_strict_local_response_inventory() &&
               strict_local_response_table_is_valid();
    }

    u16 pre_route_policy_id(u8 method_key) const {
        if (!strict_local_response_table_is_valid()) return 0;
        return pre_route_policy_id_validated(method_key);
    }

private:
    u16 pre_route_policy_id_validated(u8 method_key) const {
        const u32 slot = route_method_slot_from_key(method_key);
        if (slot == kRouteMethodSlotInvalid || slot == kRouteMethodAny) return 0;
        return pre_route_policy_ids[slot];
    }

public:
    // Raw origin-form exact lookup. Query bytes are outside the selector; no
    // canonicalization is performed. Callers separately enforce the mandatory
    // full-target fragment witness before invoking this helper.
    u16 match_exact_strict_local_response(Str raw_target, u8 method_key) const {
        if (!strict_local_response_table_is_valid()) return 0;
        return match_exact_strict_local_response_validated(raw_target, method_key);
    }

private:
    u16 match_exact_strict_local_response_validated(Str raw_target, u8 method_key) const {
        if (raw_target.ptr == nullptr || raw_target.len.value() == 0 || raw_target.ptr[0] != '/' ||
            method_key == kRouteMethodInvalid || method_key == kRouteMethodAny ||
            route_method_slot_from_key(method_key) == kRouteMethodSlotInvalid)
            return 0;
        auto match_method = [&](u8 wanted) -> u16 {
            for (::safecpp::range_int<0> i;
                 i < range_int{exact_strict_local_response_binding_count}.value();
                 ++i) {
                const auto& binding = exact_strict_local_response_bindings[i.index()];
                if (binding.path_view != ExactPathView::Raw || binding.method != wanted ||
                    raw_target.len.value() < range_int{binding.path_len}.to<i64>())
                    continue;
                bool equal = true;
                for (::safecpp::range_int<0> byte; byte < range_int{binding.path_len}.value();
                     ++byte)
                    equal &= raw_target.ptr[byte.index()] == binding.path[byte.index()];
                if (!equal) continue;
                if (raw_target.len.value() == range_int{binding.path_len}.value() ||
                    raw_target.ptr[binding.path_len] == '?')
                    return binding.policy_id;
            }
            return 0;
        };
        const u16 exact = match_method(method_key);
        return exact != 0 ? exact : match_method(kRouteMethodAny);
    }

public:
    // Exact strict-local lookup over two independently supplied selection
    // views. The caller owns storage provenance for both ranges and must supply
    // the complete raw target plus an already-computed slash-normalized,
    // path-only fixed point. This helper never allocates, normalizes, or mutates
    // either input. Invalid table/input state is distinct from a valid miss so a
    // caller can fail closed rather than silently continue to prefix routing.
    // Selection order is Raw concrete, SlashNormalized concrete, Raw ANY,
    // SlashNormalized ANY.
    ExactStrictLocalResponseMatchResult match_exact_strict_local_response_views(
        Str raw_target, Str slash_normalized_path, u8 method_key) const {
        if (!strict_local_response_table_is_valid()) return {};
        return match_exact_strict_local_response_views_validated(
            raw_target, slash_normalized_path, method_key);
    }

private:
    ExactStrictLocalResponseMatchResult match_exact_strict_local_response_views_validated(
        Str raw_target, Str slash_normalized_path, u8 method_key) const {
        const ExactStrictLocalResponseMatchResult invalid{
            ExactStrictLocalResponseMatchState::InvalidInput, 0};
        if (raw_target.ptr == nullptr || raw_target.len.value() == 0 ||
            slash_normalized_path.ptr == nullptr || slash_normalized_path.len.value() == 0 ||
            slash_normalized_path.len.value() >
                range_constant<kMaxExactStrictLocalResponsePathLen>().value() ||
            method_key == kRouteMethodInvalid || method_key == kRouteMethodAny ||
            route_method_slot_from_key(method_key) == kRouteMethodSlotInvalid)
            return invalid;
        uintptr_t raw_end, normalized_end;
        if (!raw_byte_span_address_end(raw_target.ptr, raw_target.len.to_u64(), &raw_end) ||
            !raw_byte_span_address_end(
                slash_normalized_path.ptr, slash_normalized_path.len.to_u64(), &normalized_end))
            return invalid;
        if (raw_target.ptr[0] != '/' || slash_normalized_path.ptr[0] != '/') return invalid;
        bool previous_slash = false;
        for (::safecpp::range_int<0> i; i < slash_normalized_path.len.value(); ++i) {
            const char byte = slash_normalized_path.ptr[i.index()];
            const u8 unsigned_byte = byte_value(byte);
            if (byte == '?' || byte == '#' || unsigned_byte < 0x20 || unsigned_byte == 0x7f ||
                (byte == '/' && previous_slash))
                return invalid;
            previous_slash = byte == '/';
        }

        auto match = [&](ExactPathView view, u8 wanted) -> u16 {
            const Str target = view == ExactPathView::Raw ? raw_target : slash_normalized_path;
            for (::safecpp::range_int<0> i;
                 i < range_int{exact_strict_local_response_binding_count}.value();
                 ++i) {
                const auto& binding = exact_strict_local_response_bindings[i.index()];
                if (binding.path_view != view || binding.method != wanted ||
                    target.len.value() < range_int{binding.path_len}.to<i64>())
                    continue;
                bool equal = true;
                for (::safecpp::range_int<0> byte; byte < range_int{binding.path_len}.value();
                     ++byte)
                    equal &= target.ptr[byte.index()] == binding.path[byte.index()];
                if (!equal) continue;
                if (view == ExactPathView::SlashNormalized) {
                    if (target.len.value() == range_int{binding.path_len}.value())
                        return binding.policy_id;
                } else if (target.len.value() == range_int{binding.path_len}.value() ||
                           target.ptr[binding.path_len] == '?') {
                    return binding.policy_id;
                }
            }
            return 0;
        };
        const ExactPathView views[] = {ExactPathView::Raw,
                                       ExactPathView::SlashNormalized,
                                       ExactPathView::Raw,
                                       ExactPathView::SlashNormalized};
        const u8 methods[] = {method_key, method_key, kRouteMethodAny, kRouteMethodAny};
        for (const auto i : ::safecpp::checked_index_range<4>::constant<4>()) {
            const u16 id = match(views[i.index()], methods[i.index()]);
            if (id != 0) return {ExactStrictLocalResponseMatchState::Match, id};
        }
        return {ExactStrictLocalResponseMatchState::Miss, 0};
    }

public:
    bool strict_local_response_policy_id_is_owned(u16 id) const {
        if (id == 0 || id > strict_local_response_policy_count ||
            strict_local_response_policy_count > kMaxStrictLocalResponsePolicies ||
            strict_local_response_bytes_used > kStrictLocalResponseBytesPoolBytes)
            return false;
        const auto& policy = strict_local_response_policies[::rut::one_based_index(id)];
        return strict_local_response_bytes_owned(policy.reason) &&
               strict_local_response_bytes_owned(policy.content_type) &&
               strict_local_response_bytes_owned(policy.server) &&
               strict_local_response_bytes_owned(policy.body) &&
               strict_local_response_policy_spec_valid_for_internal_propagation(policy);
    }

private:
    u16 add_validated_strict_local_response_policy(const StrictLocalResponsePolicySpec& policy);

public:
    // Incremental public builder. Dedup is semantic and stable (first insertion wins).
    u16 add_strict_local_response_policy(const StrictLocalResponsePolicySpec& policy);

    u16 add_strict_local_response_policy_for_internal_propagation(
        const StrictLocalResponsePolicySpec& policy);

    bool set_unmatched_policy_id(u8 method_key, u16 policy_id);

    bool set_pre_route_policy_id(u8 method_key, u16 policy_id);

    bool append_exact_strict_local_response_binding(const ExactStrictLocalResponseBinding& source,
                                                    u16 owned_policy_id);

private:
    bool copy_validated_strict_local_response_table_from_owned(const RouteConfig& source);

public:
    // Copy a complete already-owned public table without allocation. Every check and
    // every possible false return precedes the first destination write; once
    // commit starts it only copies bounded arrays and rebases proven pool views.
    bool copy_strict_local_response_table_from_owned(const RouteConfig& source);

    bool copy_strict_local_response_table_from_owned_for_internal_propagation(
        const RouteConfig& source);

    bool copy_unmatched_policy_table_from_owned(const RouteConfig& source);

    bool copy_unmatched_policy_table_from_owned_for_internal_propagation(const RouteConfig& source);

private:
    bool install_validated_strict_local_response_table_with_pre_route(
        const StrictLocalResponsePolicySpec* policies,
        u32 policy_count,
        const u16* pre_route_ids,
        const u16* method_policy_ids,
        const ExactStrictLocalResponseBinding* exact_bindings,
        u32 exact_binding_count) {
        if (has_strict_local_response_table_inventory()) return false;

        auto replay = [&](RouteConfig& target) {
            u16 remap[kMaxStrictLocalResponsePolicies]{};
            for (::safecpp::range_int<0> i; i < range_int{policy_count}.value(); ++i) {
                remap[i.index()] =
                    target.add_validated_strict_local_response_policy(policies[i.index()]);
                if (remap[i.index()] == 0) return false;
            }
            for (::safecpp::range_int<1> slot;
                 slot < range_constant<kStrictLocalResponseMethodSlots>().value();
                 ++slot) {
                range_int<0, kStrictLocalResponseMethodSlots> bounded_slot;
                if (!bounded_slot.try_set(slot.value())) return false;
                const u16 source_id = pre_route_ids[bounded_slot.index()];
                if (source_id != 0 &&
                    !target.set_pre_route_policy_id(bounded_slot.to<u8>(),
                                                    remap[::rut::one_based_index(source_id)]))
                    return false;
            }
            for (::safecpp::range_int<0> slot;
                 slot < range_constant<kStrictLocalResponseMethodSlots>().value();
                 ++slot) {
                range_int<0, kStrictLocalResponseMethodSlots> bounded_slot;
                if (!bounded_slot.try_set(slot.value())) return false;
                const u16 source_id = method_policy_ids[bounded_slot.index()];
                if (source_id != 0 &&
                    !target.set_unmatched_policy_id(bounded_slot.to<u8>(),
                                                    remap[::rut::one_based_index(source_id)]))
                    return false;
            }
            for (::safecpp::range_int<0> i; i < range_int{exact_binding_count}.value(); ++i) {
                const u16 source_id = exact_bindings[i.index()].policy_id;
                if (!target.append_exact_strict_local_response_binding(
                        exact_bindings[i.index()], remap[::rut::one_based_index(source_id)]))
                    return false;
            }
            return target.strict_local_response_table_is_valid();
        };
        auto probe = make_mapped<RouteConfig>();
        if (!probe || !replay(*probe)) return false;
        return copy_validated_strict_local_response_table_from_owned(*probe);
    }

public:
    bool install_strict_local_response_table_with_pre_route(
        const StrictLocalResponsePolicySpec* policies,
        u32 policy_count,
        const u16* pre_route_ids,
        const u16* method_policy_ids,
        const ExactStrictLocalResponseBinding* exact_bindings,
        u32 exact_binding_count) {
        if (!strict_local_response_source_table_valid(policies,
                                                      policy_count,
                                                      pre_route_ids,
                                                      method_policy_ids,
                                                      exact_bindings,
                                                      exact_binding_count))
            return false;
        return install_validated_strict_local_response_table_with_pre_route(policies,
                                                                            policy_count,
                                                                            pre_route_ids,
                                                                            method_policy_ids,
                                                                            exact_bindings,
                                                                            exact_binding_count);
    }

    bool install_strict_local_response_table_with_pre_route_for_internal_propagation(
        const StrictLocalResponsePolicySpec* policies,
        u32 policy_count,
        const u16* pre_route_ids,
        const u16* method_policy_ids,
        const ExactStrictLocalResponseBinding* exact_bindings,
        u32 exact_binding_count) {
        if (!strict_local_response_source_table_valid_for_internal_propagation(policies,
                                                                               policy_count,
                                                                               pre_route_ids,
                                                                               method_policy_ids,
                                                                               exact_bindings,
                                                                               exact_binding_count))
            return false;
        return install_validated_strict_local_response_table_with_pre_route(policies,
                                                                            policy_count,
                                                                            pre_route_ids,
                                                                            method_policy_ids,
                                                                            exact_bindings,
                                                                            exact_binding_count);
    }

    // Install one complete table transactionally. A fresh RouteConfig probes
    // deterministic dedup/remap; no destination byte changes until that probe
    // has accepted the whole input, after which commit is infallible.
    bool install_strict_local_response_table(const StrictLocalResponsePolicySpec* policies,
                                             u32 policy_count,
                                             const u16* method_policy_ids,
                                             const ExactStrictLocalResponseBinding* exact_bindings,
                                             u32 exact_binding_count) {
        if (has_strict_local_response_table_inventory()) return false;
        if (!strict_local_response_source_table_valid(
                policies, policy_count, method_policy_ids, exact_bindings, exact_binding_count))
            return false;
        auto replay = [&](RouteConfig& target) {
            u16 remap[kMaxStrictLocalResponsePolicies]{};
            for (::safecpp::range_int<0> i; i < range_int{policy_count}.value(); ++i) {
                remap[i.index()] =
                    target.add_validated_strict_local_response_policy(policies[i.index()]);
                if (remap[i.index()] == 0) return false;
            }
            for (::safecpp::range_int<0> slot;
                 slot < range_constant<kStrictLocalResponseMethodSlots>().value();
                 ++slot) {
                range_int<0, kStrictLocalResponseMethodSlots> bounded_slot;
                if (!bounded_slot.try_set(slot.value())) return false;
                const u16 source_id = method_policy_ids[bounded_slot.index()];
                if (source_id == 0) continue;
                if (!target.set_unmatched_policy_id(bounded_slot.to<u8>(),
                                                    remap[::rut::one_based_index(source_id)]))
                    return false;
            }
            for (::safecpp::range_int<0> i; i < range_int{exact_binding_count}.value(); ++i) {
                const u16 source_id = exact_bindings[i.index()].policy_id;
                if (!target.append_exact_strict_local_response_binding(
                        exact_bindings[i.index()], remap[::rut::one_based_index(source_id)]))
                    return false;
            }
            return target.strict_local_response_table_is_valid();
        };
        auto probe = make_mapped<RouteConfig>();
        if (!probe || !replay(*probe)) return false;
        return copy_validated_strict_local_response_table_from_owned(*probe);
    }

    bool install_strict_local_response_table_for_internal_propagation(
        const StrictLocalResponsePolicySpec* policies,
        u32 policy_count,
        const u16* method_policy_ids,
        const ExactStrictLocalResponseBinding* exact_bindings,
        u32 exact_binding_count) {
        const u16 empty_pre_route[kStrictLocalResponseMethodSlots]{};
        return install_strict_local_response_table_with_pre_route_for_internal_propagation(
            policies,
            policy_count,
            empty_pre_route,
            method_policy_ids,
            exact_bindings,
            exact_binding_count);
    }

    bool install_unmatched_policy_table(const StrictLocalResponsePolicySpec* policies,
                                        u32 policy_count,
                                        const u16* method_policy_ids) {
        const ExactStrictLocalResponseBinding empty[kMaxExactStrictLocalResponseBindings]{};
        return install_strict_local_response_table(
            policies, policy_count, method_policy_ids, empty, 0);
    }

    bool install_unmatched_policy_table_for_internal_propagation(
        const StrictLocalResponsePolicySpec* policies,
        u32 policy_count,
        const u16* method_policy_ids) {
        const ExactStrictLocalResponseBinding empty[kMaxExactStrictLocalResponseBindings]{};
        return install_strict_local_response_table_for_internal_propagation(
            policies, policy_count, method_policy_ids, empty, 0);
    }

    // Populate the active dispatch's state with a newly-written
    // routes[route_count] entry. Returns false on:
    //   - a structural capacity hit in that dispatch's data
    //     structure (e.g., trie node-pool exhaustion),
    //   - an unknown / non-canonical dispatch pointer.
    //
    // The fail-closed default is deliberate. Round-4 of #43
    // tightened set_dispatch() to admit only canonical singleton
    // dispatch pointers, so the "unknown dispatch" branch should
    // not occur in normal use. We still reject it here as defense
    // in depth: without explicit per-impl handling the auxiliary
    // state for that dispatch would not be built, and match()
    // would systematically miss. Refusing add_* keeps the failure
    // loud rather than silent.
    //
    // Branches are narrow — body of each is exactly that impl's
    // `insert`. New impls add a branch here; the rest of add_*
    // doesn't change.
    bool populate_dispatch_state(const RouteEntry& r);

    // Add a proxy route: path prefix → upstream target.
    // Returns false if:
    //   - the route table is full,
    //   - upstream_id is out of range,
    //   - the path is malformed (see is_routable_path),
    //   - the path is too long for RouteEntry::path,
    //   - the method key is not recognized (legacy first-char method
    //     bytes are normalized before insertion),
    //   - the active dispatch's state ran out of capacity,
    //   - the active dispatch is not one of the canonical singletons
    //     (see populate_dispatch_state).
    bool add_proxy(const char* path, u8 method, u16 upstream_id);

    // Add a Proxy route that TERMINATES WebSocket upgrades: on a 101 the data phase is
    // frame-inspected and each message handed to `handler` (forward/drop/close), bounded
    // by `max_message_size` (at most one buffer slice). Same failure modes as
    // add_proxy() plus handler, size, UTF-8, and bounded-table validation. Policy
    // arrays are copied, but their text views must outlive the route configuration.
    [[nodiscard]] bool add_ws_terminate(const char* path,
                                        u8 method,
                                        u16 upstream_id,
                                        WsMessageHandlerFn handler,
                                        i64 max_message_size,
                                        u16 close_code = 1000,
                                        WsTextRewrite forward_text = {},
                                        Str close_reason = {},
                                        const WsClosePolicy* close_policies = nullptr,
                                        i64 close_policy_count = 0,
                                        const WsTextRewrite* forward_texts = nullptr,
                                        i64 forward_text_count = 0,
                                        Str subprotocol = {});

    // Attach terminate-mode metadata to an already registered HTTP JIT route.
    // The compiler uses this after `register_jit_routes` so HTTP guards execute
    // before the handler's Forward outcome can open the configured upstream.
    [[nodiscard]] bool attach_ws_terminate_to_jit(u32 route_index,
                                                  const char* path,
                                                  u8 method,
                                                  u16 upstream_id,
                                                  WsMessageHandlerFn handler,
                                                  i64 max_message_size,
                                                  u16 close_code = 1000,
                                                  WsTextRewrite forward_text = {},
                                                  Str close_reason = {},
                                                  const WsClosePolicy* close_policies = nullptr,
                                                  i64 close_policy_count = 0,
                                                  const WsTextRewrite* forward_texts = nullptr,
                                                  i64 forward_text_count = 0,
                                                  Str subprotocol = {});

    // Set a route's rate limit to a single token-bucket rule (`max` per
    // `window_sec`, burst capacity defaulting to `max`, per-client-IP key),
    // replacing any existing rules. 0/0 leaves the route unlimited. Returns false
    // on a bad index or unrepresentable policy. For stacked rules use
    // add_route_rate_limit_rule; refine the key with add_route_rate_limit_key.
    [[nodiscard]] bool set_route_rate_limit(u32 idx, i64 max, i64 window_sec, i64 burst = 0);

    // Append an additional rate-limit rule to a route (stacking): a request must
    // pass every rule. `scope` selects per-shard (default) or process-shared global; `burst`
    // is the bucket capacity (0 → defaults to `max`). Returns false on a bad index
    // or when the rule set is full. Failed mutations leave existing metadata intact.
    [[nodiscard]] bool add_route_rate_limit_rule(u32 idx,
                                                 i64 max,
                                                 i64 window_sec,
                                                 RateLimitScope scope = RateLimitScope::Shard,
                                                 i64 burst = 0);

    // Append one metering-key component to a route's *most recently added* rule
    // (IP / header / query / cookie / param). With no components a rule meters
    // per client IP; each appended component adds a dimension, so it counts per
    // unique tuple. `name` is ignored for Ip, but `name_len` must be zero for Ip.
    // Returns false on a bad index, when the route has no rule yet, the key is
    // full, a name exceeds 32 bytes, or existing metadata fails validation.
    // Failed mutations leave metadata intact.
    [[nodiscard]] bool add_route_rate_limit_key(u32 idx,
                                                RateLimitKeyKind kind,
                                                const char* name,
                                                i64 name_len);

    // Recompute all immutable rate-limit namespaces after direct hand-built
    // RouteEntry mutation. Public construction helpers call this automatically;
    // callers that write the exposed POD rule set directly must finalize before
    // publishing the config. Runtime enforcement fails closed on any missing ID.
    bool refresh_route_rate_limit_ids(u32 idx);

    bool refresh_all_rate_limit_ids();

    // Native artifacts and hand-built configs must use a canonical feature flag.
    bool password_gateway_metadata_valid() const {
        if (route_count > kMaxRoutes) return false;
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < route_count; ++i)
            if (routes[i.index()].needs_password_gateway > 1 ||
                (routes[i.index()].needs_password_gateway &&
                 routes[i.index()].action != RouteAction::JitHandler))
                return false;
        return true;
    }
    bool requires_password_gateway() const {
        if (!password_gateway_metadata_valid()) return false;
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < route_count; ++i)
            if (routes[i.index()].needs_password_gateway) return true;
        return false;
    }

    [[nodiscard]] bool jwe_metadata_valid() const {
        checked_index_range<kMaxRoutes> indices;
        if (!checked_index_range<kMaxRoutes>::try_make(route_count, &indices)) return false;
        for (const auto i : indices) {
            const auto& route = i.at(routes);
            if (route.needs_jwe > 1 || (route.needs_jwe && route.action != RouteAction::JitHandler))
                return false;
        }
        return true;
    }
    [[nodiscard]] bool requires_jwe() const {
        checked_index_range<kMaxRoutes> indices;
        if (!jwe_metadata_valid() ||
            !checked_index_range<kMaxRoutes>::try_make(route_count, &indices))
            return false;
        for (const auto i : indices)
            if (i.at(routes).needs_jwe) return true;
        return false;
    }

    // Publication trust boundary for hand-built or compiler-produced routes.
    // Every route must carry IDs computed from exactly its current semantic
    // policy; stale nonzero IDs and malformed POD bounds are rejected.
    bool rate_limit_ids_valid() const {
        if (route_count > kMaxRoutes) return false;
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < route_count; ++i)
            if (!rate_limit_route_ids_match(routes[i.index()])) return false;
        return true;
    }

    // Attach bounded public GET caching (seconds, 0 disables).
    bool set_route_http_cache(u32 idx, u32 ttl);
    [[nodiscard]] bool set_route_compress(i64 idx, RouteCompressConfig compress);
    // Attach a per-route client-send byte rate (bytes/sec, 0 disables). Set by
    // the @throttle decorator via register_jit_routes. Returns false on a bad
    // index.
    bool set_route_throttle(u32 idx, u32 down_bps);

    // Cap concurrent in-flight proxied requests to an upstream (by id). 0 =
    // unlimited. Over the cap the runtime answers 503 before connecting. Returns
    // false on a bad upstream id.
    bool set_upstream_max_inflight(u32 uid, u32 max_inflight);

    // Attach active health-check config to an upstream (by id).
    // `path` (length `path_len`, not required to be
    // NUL-terminated) is the probe path; `interval_ms` the probe period;
    // `status` the status code that marks a backend healthy. Returns false on a
    // bad upstream id, an over-long path, a non-origin-form path (empty, missing
    // the leading '/', or containing bytes that would break the request line),
    // or an impossible expected HTTP status. TCP mode requires zero path length
    // and status instead. timeout_ms is zero (inherit) or whole seconds 1..60.
    bool set_upstream_health_check(u32 uid,
                                   const char* path,
                                   u32 path_len,
                                   u32 interval_ms,
                                   u16 status,
                                   ActiveHealthThresholds thresholds = {},
                                   ActiveHealthType type = ActiveHealthType::Http,
                                   u32 timeout_ms = 0,
                                   Str host = {},
                                   ActiveHealthStatuses statuses = {},
                                   bool require_initial_success = false,
                                   u32 unhealthy_interval_ms = 0,
                                   u8 concurrency = 0,
                                   ActiveHealthStatuses unhealthy = {},
                                   ActiveHealthHeaders headers = {},
                                   Str https_sni = {});

    // Add a static response route. Same failure modes as add_proxy(),
    // minus the upstream-id check that doesn't apply here.
    bool add_static(const char* path, u8 method, u16 status);

private:
    using WsClosePolicyCount = range_int<0, __int128_t{kWsMaxClosePolicies} + 1>;
    using WsForwardTextCount = range_int<0, __int128_t{kWsMaxForwardTexts} + 1>;

    [[nodiscard]] static bool ws_terminate_metadata_valid(WsMessageHandlerFn handler,
                                                          i64 max_message_size,
                                                          u16 close_code,
                                                          WsTextRewrite forward_text,
                                                          Str close_reason,
                                                          const WsClosePolicy* close_policies,
                                                          WsClosePolicyCount close_policy_count,
                                                          const WsTextRewrite* forward_texts,
                                                          WsForwardTextCount forward_text_count,
                                                          Str subprotocol);

    static void set_ws_terminate_metadata(RouteEntry& route,
                                          WsMessageHandlerFn handler,
                                          u32 max_message_size,
                                          u16 close_code,
                                          WsTextRewrite forward_text,
                                          Str close_reason,
                                          const WsClosePolicy* close_policies,
                                          WsClosePolicyCount close_policy_count,
                                          const WsTextRewrite* forward_texts,
                                          WsForwardTextCount forward_text_count,
                                          Str subprotocol);

    friend bool register_jit_routes(RouteConfig& cfg,
                                    const rir::Module& mod,
                                    jit::JitEngine& engine);
    friend bool register_jit_routes_for_internal_propagation(RouteConfig& cfg,
                                                             const rir::Module& mod,
                                                             jit::JitEngine& engine);
    friend bool detail::register_verified_jit_routes(RouteConfig& cfg,
                                                     const rir::Module& mod,
                                                     jit::JitEngine& engine);

    // Verified-RIR publication entry. Deferred modes are inaccessible to native
    // callers and admitted only after register_jit_routes verifies the module.
    bool add_verified_jit_handler(const char* path,
                                  u8 method,
                                  jit::HandlerFn fn,
                                  bool needs_req_body,
                                  ForwardPreflightMode forward_preflight_mode,
                                  u16 preflight_forward_policy_bundle_id,
                                  Str host = {});

public:
    // Add a JIT-handler route. Handler is invoked on match; its HandlerResult
    // tells the runtime what to do next (return status, forward, or yield).
    // Same failure modes as add_proxy() plus null-fn check. Native callers are
    // intentionally limited to None/EagerDirect metadata.
    bool add_jit_handler(const char* path,
                         u8 method,
                         jit::HandlerFn fn,
                         bool needs_req_body,
                         ForwardPreflightMode forward_preflight_mode,
                         u16 preflight_forward_policy_bundle_id,
                         Str host = {});

    // Source-compatible legacy registration. A nonzero historical marker is
    // always the already-supported eager-direct mode; it can never opt into
    // deferred post-selection behavior.
    bool add_jit_handler(const char* path,
                         u8 method,
                         jit::HandlerFn fn,
                         bool needs_req_body = false,
                         u16 preflight_forward_policy_bundle_id = 0);

    // Register a response body. Copies the bytes into body_pool so the
    // caller doesn't need to keep the source alive. Returns a 1-based
    // index (0 is reserved as "no body") that JIT handlers can encode
    // in the HandlerResult upstream_id slot for ReturnStatus.
    // Returns 0 if the body table or pool is full, or if the arguments
    // are nonsensical (null data with non-zero len).
    [[nodiscard]] u16 add_response_body(const char* data, i64 len);

    // For loaders that retain the source/RIR for the entire config lifetime.
    // No copy or allocation; ordinary callers continue to use add_response_body.
    // Bodies at least this large get a sealed memfd (attach_response_body_files).
    static constexpr u32 kFileBodyMinLen = 64 * 1024;

    [[nodiscard]] u16 add_response_body_view(const char* data, i64 len);

    // Register a response header set. `keys[i]` / `key_lens[i]` and
    // `values[i]` / `value_lens[i]` describe the i-th pair (i in
    // [0, count)). Bytes are copied into header_bytes_pool so callers
    // don't need to keep the source alive. Returns a 1-based index
    // (0 reserved as "no custom headers") that JIT handlers encode in
    // HandlerResult.next_state for ReturnStatus.
    //
    // Returns 0 on any of:
    //   - count == 0 or null pointer tables
    //   - null data + non-zero len for any pair
    //   - capacity failure: sets table, (key, value) arrays (per-set
    //     cap = kMaxHeadersPerSet), or bytes pool
    //   - validation failure: key fails the HTTP tchar grammar, value
    //     contains control chars, or key names a reserved framing
    //     header (Content-Length / Transfer-Encoding / Connection)
    // Duplicate names are allowed so Response.add can represent fields such
    // as Set-Cookie. The map-literal parser still rejects duplicates because
    // that syntax describes singleton entries; ordered Response builders do
    // not.
    u16 add_response_header_set(const char* const* keys,
                                const u32* key_lens,
                                const char* const* values,
                                const u32* value_lens,
                                u32 count);

    // Register a validated response-policy object. All string fields are
    // copied into RouteConfig-owned storage; no compiler-arena pointer escapes
    // into the active config. Returns a 1-based ID, or zero on rejection.
    u16 add_response_policy(const ForwardResponsePolicySpec& policy);

    bool response_policy_id_is_valid(u16 id) const {
        return id != 0 && id <= response_policy_count &&
               admitted_response_policy_valid(response_policies[::rut::one_based_index(id)]);
    }

    u16 add_failure_policy(const ForwardFailurePolicySpec& policy);

    u16 add_policy_bundle(
        u16 response_policy_id,
        u16 failure_policy_id,
        u16 timeout_failure_policy_id = 0,
        u8 response_read_timeout_seconds = 0,
        ForwardResponseBufferingMode response_buffering = ForwardResponseBufferingMode::None);

    bool failure_policy_id_is_valid(u16 id) const {
        return failure_policy_count <= kMaxForwardFailurePolicies && id != 0 &&
               id <= failure_policy_count &&
               admitted_forward_failure_policy_valid(failure_policies[::rut::one_based_index(id)]);
    }

    bool timeout_failure_policy_id_is_valid(u16 id) const {
        return failure_policy_count <= kMaxForwardFailurePolicies && id != 0 &&
               id <= failure_policy_count &&
               admitted_forward_timeout_failure_policy_valid(
                   failure_policies[::rut::one_based_index(id)]);
    }

    // Full validation of every forward policy table, run once when a config is
    // published to a shard. The add_* builders already validate, but the
    // tables are public and a hand-built config can bypass them; runtime
    // re-checks of admitted policies skip the byte scans in release builds
    // (kRescanAdmittedPolicies), so publication is the trust boundary.
    // Every string must also be RouteConfig-owned: a caller-owned buffer could
    // change after publication, when release builds no longer re-scan it.
    bool forward_policy_tables_valid() const;

    bool policy_bundle_id_is_valid(u16 id) const {
        if (policy_bundle_count > kMaxForwardPolicyBundles || id == 0 || id > policy_bundle_count)
            return false;
        const auto& b = policy_bundles[::rut::one_based_index(id)];
        if ((b.response_policy_id != 0 && !response_policy_id_is_valid(b.response_policy_id)) ||
            (b.failure_policy_id != 0 && !failure_policy_id_is_valid(b.failure_policy_id)) ||
            (b.response_read_timeout_seconds != 0 &&
             !response_read_timeout_seconds_valid(b.response_read_timeout_seconds)) ||
            !forward_response_buffering_mode_valid(b.response_buffering) ||
            (b.response_read_timeout_seconds == 0 && b.failure_policy_id == 0))
            return false;
        // `header_order: .upstream` is ordinary-forward-only (see analyze.cc
        // and compile_to_config.h): this is the trust boundary
        // `forward_policy_tables_valid()` relies on for a hand-built
        // RouteConfig, so repeat the invariant here too — the deadline
        // helpers in response_read_deadline.h fail closed if it is ever
        // violated, but a config should never publish one in the first
        // place.
        if (b.response_policy_id != 0 &&
            response_policies[::rut::one_based_index(b.response_policy_id)].header_order ==
                ResponsePolicyHeaderOrder::Upstream &&
            (b.response_read_timeout_seconds != 0 ||
             b.response_buffering != ForwardResponseBufferingMode::None ||
             b.timeout_failure_policy_id != 0))
            return false;
        // Envoy H1 status 503 / header_order: .lengthTypeDateServer is
        // ordinary connect-failure-only, mirroring the response_policy
        // header_order: .upstream trust-boundary re-check above: the
        // response-read-deadline preflight hard-requires the default failure
        // policy's status to be 502 and closes the downstream connection on
        // mismatch, so this trust boundary must reject the same combination.
        if (b.failure_policy_id != 0 &&
            failure_policies[::rut::one_based_index(b.failure_policy_id)].header_order ==
                FailurePolicyHeaderOrder::LengthTypeDateServer &&
            b.response_read_timeout_seconds != 0)
            return false;
        if (b.response_buffering != ForwardResponseBufferingMode::None) {
            if (!forward_response_buffering_uses_content_length_machinery(b.response_buffering) ||
                !response_read_timeout_seconds_valid(b.response_read_timeout_seconds) ||
                b.response_policy_id == 0 || b.failure_policy_id == 0 ||
                b.timeout_failure_policy_id == 0 ||
                !timeout_failure_policy_id_is_valid(b.timeout_failure_policy_id))
                return false;
            const auto& response = response_policies[::rut::one_based_index(b.response_policy_id)];
            const auto& failure = failure_policies[::rut::one_based_index(b.failure_policy_id)];
            const auto& timeout =
                failure_policies[::rut::one_based_index(b.timeout_failure_policy_id)];
            // The entry checks above already validated all three complete policy shapes.
            // The buffering role only needs these tuple fields; all Reject modes also satisfy
            // the suppress-body equality check in the legacy None path below.
            return response.version == ResponsePolicyVersion::Http11 &&
                   response.framing == ResponsePolicyFraming::ContentLength &&
                   response.connection == ResponsePolicyConnection::Request &&
                   response.head_mode == ResponsePolicyHeadMode::Reject &&
                   failure.head_mode == FailurePolicyHeadMode::Reject &&
                   timeout.head_mode == FailurePolicyHeadMode::Reject;
        }
        if (b.timeout_failure_policy_id == 0) return true;
        if (b.response_policy_id == 0 || b.failure_policy_id == 0 ||
            !timeout_failure_policy_id_is_valid(b.timeout_failure_policy_id))
            return false;
        const bool response_suppress =
            response_policies[::rut::one_based_index(b.response_policy_id)].head_mode ==
            ResponsePolicyHeadMode::SuppressBody;
        const bool failure_suppress =
            failure_policies[::rut::one_based_index(b.failure_policy_id)].head_mode ==
            FailurePolicyHeadMode::SuppressBody;
        const bool timeout_suppress =
            failure_policies[::rut::one_based_index(b.timeout_failure_policy_id)].head_mode ==
            FailurePolicyHeadMode::SuppressBody;
        return response_suppress == failure_suppress && failure_suppress == timeout_suppress;
    }

    // Register foundation-only target-transform metadata. Strings are copied
    // into RouteConfig-owned storage; no compiler/RIR pointer escapes here.
    u16 add_target_transform(const ForwardTargetTransformSpec& spec);

    bool target_transform_id_is_valid(u16 id) const {
        return forward_target_transform_id_is_valid(id, target_transform_count) &&
               forward_target_transform_spec_valid(target_transforms[::rut::one_based_index(id)]);
    }

    // Register foundation-only redirect metadata. Strings are copied into
    // RouteConfig-owned storage; no compiler/RIR pointer escapes here.
    [[nodiscard]] bool redirect_policy_string_is_owned(Str value) const {
        if (value.len.value() == 0) return true;
        return redirect_policy_bytes_used <= kRedirectPolicyBytesPoolBytes &&
               byte_span_within(
                   redirect_policy_bytes, redirect_policy_bytes_used, value.ptr, value.len.value());
    }

    bool redirect_policy_strings_are_owned(const RedirectPolicySpec& policy) const {
        const Str fields[] = {policy.reason,
                              policy.server,
                              policy.content_type,
                              policy.static_authority,
                              policy.target_path,
                              policy.body};
        for (const Str field : fields)
            if (!redirect_policy_string_is_owned(field)) return false;
        return true;
    }

    u16 add_redirect_policy(const RedirectPolicySpec& policy);

    // Validate and publish a complete borrowed table. The count and byte
    // watermark are committed only after every entry has been prevalidated,
    // so a malformed table cannot become partially visible in cfg.
    bool add_redirect_policy_table(const RedirectPolicySpec* specs, u32 count);

    bool redirect_policy_id_is_valid(u16 id) const {
        return redirect_policy_count <= kMaxRedirectPolicies &&
               redirect_policy_bytes_used <= kRedirectPolicyBytesPoolBytes && id != 0 &&
               id <= redirect_policy_count &&
               redirect_policy_strings_are_owned(redirect_policies[::rut::one_based_index(id)]) &&
               redirect_policy_spec_valid(redirect_policies[::rut::one_based_index(id)]);
    }

    // Add an upstream target. Returns its index, or error if at capacity.
    [[nodiscard]] core::Expected<i64, Error> add_upstream(const char* name,
                                                          IPv4AddressBits ip,
                                                          u16 port);

    // Append an additional backend endpoint to an existing upstream (for
    // load balancing). `idx` must be a previously added upstream. Returns
    // false on a bad index or a full backend list.
    [[nodiscard]] bool add_upstream_backend(i64 idx, IPv4AddressBits ip, u16 port) {
        if (idx < 0 || idx >= range_int{upstream_count}.value()) return false;
        return upstreams[idx].add_addr(ip, port);
    }

private:
    [[nodiscard]] static constexpr bool try_firewall_cidr_mask(u8 prefix_len,
                                                               IPv4AddressBits* mask) {
        range_int<0, 33> prefix;
        if (!prefix.try_set(prefix_len)) return false;
        const auto shift = range_constant<32>() - prefix.max(range_constant<1>());
        range_int<1, 0x100000001LL> host_limit;
        range_int<0, 0x100000000LL> host_mask;
        if (!host_limit.try_set(bit_mask_at<u64>(shift)) ||
            !host_mask.try_set((host_limit - range_constant<1>()).value()))
            return false;
        *mask = prefix == 0 ? 0u : ~host_mask.to<IPv4AddressBits>();
        return true;
    }

    template <typename T>
    [[nodiscard]] static bool erase_firewall_rule(T (&rules)[kMaxFirewallRules],
                                                  NativeFirewallCount* count,
                                                  i64 removed) {
        static_assert(__is_trivially_copyable(T));
        range_int<1, range_constant<kMaxFirewallRules>().value() + 1> bounded_count;
        range_int<0, kMaxFirewallRules> position;
        if (!bounded_count.try_set(*count) || !position.try_set(removed) ||
            position.value() >= bounded_count.value())
            return false;
        const auto next = position + range_constant<1>();
        const auto tail = (bounded_count - next).max(range_constant<0>());
        if (tail.value() != 0) {
            const auto bytes = tail * range_constant<sizeof(T)>();
            __builtin_memmove(rules + position.index(), rules + next.index(), bytes.to_u64());
        }
        const auto last = bounded_count - range_constant<1>();
        last.at(rules) = {};
        *count = last.template to<NativeFirewallCount>();
        return true;
    }

public:
    // Firewall helpers.
    // `ip` is host-order IPv4 (for consistency with UpstreamTarget::set_addr).
    [[nodiscard]] bool add_firewall_allow_ip(IPv4AddressBits ip) {
        for (::safecpp::range_int<0> i; i < range_int{firewall_allow_count}.value(); ++i) {
            if (firewall_allow_ips[i.index()] == ip) return true;
        }
        if (firewall_allow_count >= kMaxFirewallRules) return false;
        firewall_allow_ips[firewall_allow_count] = ip;
        firewall_allow_count =
            (range_int{firewall_allow_count}.min(range_constant<kMaxFirewallRules>()) +
             range_constant<1>())
                .to<NativeFirewallCount>();
        return true;
    }
    [[nodiscard]] bool add_firewall_allow_ip(Str ip_lit) {
        IPv4AddressBits ip = 0;
        if (!parse_ipv4_dotted(ip_lit, &ip)) return false;
        return add_firewall_allow_ip(ip);
    }
    [[nodiscard]] bool add_firewall_allow_ip(const char* ip_lit) {
        if (!ip_lit) return false;
        return add_firewall_allow_ip(cstr_as_str(ip_lit));
    }
    // `ip_network_order` uses in_addr.s_addr/getpeername representation.
    [[nodiscard]] bool add_firewall_allow_ip_network_order(IPv4AddressBits ip_network_order) {
        return add_firewall_allow_ip(ntohl(ip_network_order));
    }
    [[nodiscard]] bool remove_firewall_allow_ip(IPv4AddressBits ip) {
        for (::safecpp::range_int<0> i; i < range_int{firewall_allow_count}.value(); ++i) {
            if (firewall_allow_ips[i.index()] != ip) continue;
            return erase_firewall_rule(firewall_allow_ips, &firewall_allow_count, i.value());
        }
        return false;
    }
    [[nodiscard]] bool remove_firewall_allow_ip(Str ip_lit) {
        IPv4AddressBits ip = 0;
        if (!parse_ipv4_dotted(ip_lit, &ip)) return false;
        return remove_firewall_allow_ip(ip);
    }
    [[nodiscard]] bool remove_firewall_allow_ip(const char* ip_lit) {
        if (!ip_lit) return false;
        return remove_firewall_allow_ip(cstr_as_str(ip_lit));
    }
    [[nodiscard]] bool remove_firewall_allow_ip_network_order(IPv4AddressBits ip_network_order) {
        return remove_firewall_allow_ip(ntohl(ip_network_order));
    }
    [[nodiscard]] bool add_firewall_deny_ip(IPv4AddressBits ip) {
        for (::safecpp::range_int<0> i; i < range_int{firewall_deny_count}.value(); ++i) {
            if (firewall_deny_ips[i.index()] == ip) return true;
        }
        if (firewall_deny_count >= kMaxFirewallRules) return false;
        firewall_deny_ips[firewall_deny_count] = ip;
        firewall_deny_count =
            (range_int{firewall_deny_count}.min(range_constant<kMaxFirewallRules>()) +
             range_constant<1>())
                .to<NativeFirewallCount>();
        return true;
    }
    [[nodiscard]] bool add_firewall_deny_ip(Str ip_lit) {
        IPv4AddressBits ip = 0;
        if (!parse_ipv4_dotted(ip_lit, &ip)) return false;
        return add_firewall_deny_ip(ip);
    }
    [[nodiscard]] bool add_firewall_deny_ip(const char* ip_lit) {
        if (!ip_lit) return false;
        return add_firewall_deny_ip(cstr_as_str(ip_lit));
    }
    [[nodiscard]] bool add_firewall_deny_ip_network_order(IPv4AddressBits ip_network_order) {
        return add_firewall_deny_ip(ntohl(ip_network_order));
    }
    [[nodiscard]] bool remove_firewall_deny_ip(IPv4AddressBits ip) {
        for (::safecpp::range_int<0> i; i < range_int{firewall_deny_count}.value(); ++i) {
            if (firewall_deny_ips[i.index()] != ip) continue;
            return erase_firewall_rule(firewall_deny_ips, &firewall_deny_count, i.value());
        }
        return false;
    }
    [[nodiscard]] bool remove_firewall_deny_ip(Str ip_lit) {
        IPv4AddressBits ip = 0;
        if (!parse_ipv4_dotted(ip_lit, &ip)) return false;
        return remove_firewall_deny_ip(ip);
    }
    [[nodiscard]] bool remove_firewall_deny_ip(const char* ip_lit) {
        if (!ip_lit) return false;
        return remove_firewall_deny_ip(cstr_as_str(ip_lit));
    }
    [[nodiscard]] bool remove_firewall_deny_ip_network_order(IPv4AddressBits ip_network_order) {
        return remove_firewall_deny_ip(ntohl(ip_network_order));
    }
    [[nodiscard]] bool add_firewall_allow_port(u16 port) {
        if (port == 0) return false;
        for (::safecpp::range_int<0> i; i < range_int{firewall_allow_port_count}.value(); ++i) {
            if (firewall_allow_ports[i.index()] == port) return true;
        }
        if (firewall_allow_port_count >= kMaxFirewallRules) return false;
        firewall_allow_ports[firewall_allow_port_count] = port;
        firewall_allow_port_count =
            (range_int{firewall_allow_port_count}.min(range_constant<kMaxFirewallRules>()) +
             range_constant<1>())
                .to<NativeFirewallCount>();
        return true;
    }
    [[nodiscard]] bool remove_firewall_allow_port(u16 port) {
        for (::safecpp::range_int<0> i; i < range_int{firewall_allow_port_count}.value(); ++i) {
            if (firewall_allow_ports[i.index()] != port) continue;
            return erase_firewall_rule(firewall_allow_ports, &firewall_allow_port_count, i.value());
        }
        return false;
    }
    [[nodiscard]] bool add_firewall_deny_port(u16 port) {
        if (port == 0) return false;
        for (::safecpp::range_int<0> i; i < range_int{firewall_deny_port_count}.value(); ++i) {
            if (firewall_deny_ports[i.index()] == port) return true;
        }
        if (firewall_deny_port_count >= kMaxFirewallRules) return false;
        firewall_deny_ports[firewall_deny_port_count] = port;
        firewall_deny_port_count =
            (range_int{firewall_deny_port_count}.min(range_constant<kMaxFirewallRules>()) +
             range_constant<1>())
                .to<NativeFirewallCount>();
        return true;
    }
    [[nodiscard]] bool remove_firewall_deny_port(u16 port) {
        for (::safecpp::range_int<0> i; i < range_int{firewall_deny_port_count}.value(); ++i) {
            if (firewall_deny_ports[i.index()] != port) continue;
            return erase_firewall_rule(firewall_deny_ports, &firewall_deny_port_count, i.value());
        }
        return false;
    }
    [[nodiscard]] bool add_firewall_allow_cidr(IPv4AddressBits ip, u8 prefix_len) {
        IPv4AddressBits mask = 0;
        if (!try_firewall_cidr_mask(prefix_len, &mask)) return false;
        const IPv4AddressBits net_addr = ip & mask;
        for (::safecpp::range_int<0> i; i < range_int{firewall_allow_cidr_count}.value(); ++i) {
            const auto& r = firewall_allow_cidrs[i.index()];
            if (r.net_addr == net_addr && r.mask == mask) return true;
        }
        if (firewall_allow_cidr_count >= kMaxFirewallRules) return false;
        firewall_allow_cidrs[firewall_allow_cidr_count] = {net_addr, mask};
        firewall_allow_cidr_count =
            (range_int{firewall_allow_cidr_count}.min(range_constant<kMaxFirewallRules>()) +
             range_constant<1>())
                .to<NativeFirewallCount>();
        return true;
    }
    [[nodiscard]] bool add_firewall_allow_cidr(Str cidr_lit) {
        IPv4AddressBits ip = 0;
        u8 prefix_len = 0;
        if (!parse_ipv4_cidr(cidr_lit, &ip, &prefix_len)) return false;
        return add_firewall_allow_cidr(ip, prefix_len);
    }
    [[nodiscard]] bool add_firewall_allow_cidr(const char* cidr_lit) {
        if (!cidr_lit) return false;
        return add_firewall_allow_cidr(cstr_as_str(cidr_lit));
    }
    [[nodiscard]] bool add_firewall_allow_cidr_network_order(IPv4AddressBits ip_network_order,
                                                             u8 prefix_len) {
        return add_firewall_allow_cidr(ntohl(ip_network_order), prefix_len);
    }
    [[nodiscard]] bool add_firewall_allow_range(IPv4AddressBits start_ip, IPv4AddressBits end_ip) {
        if (start_ip > end_ip) return false;
        for (::safecpp::range_int<0> i; i < range_int{firewall_allow_range_count}.value(); ++i) {
            const auto& r = firewall_allow_ranges[i.index()];
            if (r.start_ip == start_ip && r.end_ip == end_ip) return true;
        }
        if (firewall_allow_range_count >= kMaxFirewallRules) return false;
        firewall_allow_ranges[firewall_allow_range_count] = {start_ip, end_ip};
        firewall_allow_range_count =
            (range_int{firewall_allow_range_count}.min(range_constant<kMaxFirewallRules>()) +
             range_constant<1>())
                .to<NativeFirewallCount>();
        return true;
    }
    [[nodiscard]] bool add_firewall_allow_range(Str range_lit) {
        IPv4AddressBits start_ip = 0;
        IPv4AddressBits end_ip = 0;
        if (!parse_ipv4_range(range_lit, &start_ip, &end_ip)) return false;
        return add_firewall_allow_range(start_ip, end_ip);
    }
    [[nodiscard]] bool add_firewall_allow_range(const char* range_lit) {
        if (!range_lit) return false;
        return add_firewall_allow_range(cstr_as_str(range_lit));
    }
    [[nodiscard]] bool add_firewall_allow_range_network_order(
        IPv4AddressBits start_ip_network_order, IPv4AddressBits end_ip_network_order) {
        return add_firewall_allow_range(ntohl(start_ip_network_order), ntohl(end_ip_network_order));
    }
    [[nodiscard]] bool remove_firewall_allow_range(IPv4AddressBits start_ip,
                                                   IPv4AddressBits end_ip) {
        if (start_ip > end_ip) return false;
        for (::safecpp::range_int<0> i; i < range_int{firewall_allow_range_count}.value(); ++i) {
            const auto& r = firewall_allow_ranges[i.index()];
            if (r.start_ip != start_ip || r.end_ip != end_ip) continue;
            return erase_firewall_rule(
                firewall_allow_ranges, &firewall_allow_range_count, i.value());
        }
        return false;
    }
    [[nodiscard]] bool remove_firewall_allow_range(Str range_lit) {
        IPv4AddressBits start_ip = 0;
        IPv4AddressBits end_ip = 0;
        if (!parse_ipv4_range(range_lit, &start_ip, &end_ip)) return false;
        return remove_firewall_allow_range(start_ip, end_ip);
    }
    [[nodiscard]] bool remove_firewall_allow_range(const char* range_lit) {
        if (!range_lit) return false;
        return remove_firewall_allow_range(cstr_as_str(range_lit));
    }
    [[nodiscard]] bool remove_firewall_allow_range_network_order(
        IPv4AddressBits start_ip_network_order, IPv4AddressBits end_ip_network_order) {
        return remove_firewall_allow_range(ntohl(start_ip_network_order),
                                           ntohl(end_ip_network_order));
    }
    [[nodiscard]] bool remove_firewall_allow_cidr(IPv4AddressBits ip, u8 prefix_len) {
        IPv4AddressBits mask = 0;
        if (!try_firewall_cidr_mask(prefix_len, &mask)) return false;
        const IPv4AddressBits net_addr = ip & mask;
        for (::safecpp::range_int<0> i; i < range_int{firewall_allow_cidr_count}.value(); ++i) {
            const auto& r = firewall_allow_cidrs[i.index()];
            if (r.net_addr != net_addr || r.mask != mask) continue;
            return erase_firewall_rule(firewall_allow_cidrs, &firewall_allow_cidr_count, i.value());
        }
        return false;
    }
    [[nodiscard]] bool remove_firewall_allow_cidr(Str cidr_lit) {
        IPv4AddressBits ip = 0;
        u8 prefix_len = 0;
        if (!parse_ipv4_cidr(cidr_lit, &ip, &prefix_len)) return false;
        return remove_firewall_allow_cidr(ip, prefix_len);
    }
    [[nodiscard]] bool remove_firewall_allow_cidr(const char* cidr_lit) {
        if (!cidr_lit) return false;
        return remove_firewall_allow_cidr(cstr_as_str(cidr_lit));
    }
    [[nodiscard]] bool remove_firewall_allow_cidr_network_order(IPv4AddressBits ip_network_order,
                                                                u8 prefix_len) {
        return remove_firewall_allow_cidr(ntohl(ip_network_order), prefix_len);
    }
    [[nodiscard]] bool add_firewall_deny_cidr(IPv4AddressBits ip, u8 prefix_len) {
        IPv4AddressBits mask = 0;
        if (!try_firewall_cidr_mask(prefix_len, &mask)) return false;
        const IPv4AddressBits net_addr = ip & mask;
        for (::safecpp::range_int<0> i; i < range_int{firewall_deny_cidr_count}.value(); ++i) {
            const auto& r = firewall_deny_cidrs[i.index()];
            if (r.net_addr == net_addr && r.mask == mask) return true;
        }
        if (firewall_deny_cidr_count >= kMaxFirewallRules) return false;
        firewall_deny_cidrs[firewall_deny_cidr_count] = {net_addr, mask};
        firewall_deny_cidr_count =
            (range_int{firewall_deny_cidr_count}.min(range_constant<kMaxFirewallRules>()) +
             range_constant<1>())
                .to<NativeFirewallCount>();
        return true;
    }
    [[nodiscard]] bool add_firewall_deny_cidr(Str cidr_lit) {
        IPv4AddressBits ip = 0;
        u8 prefix_len = 0;
        if (!parse_ipv4_cidr(cidr_lit, &ip, &prefix_len)) return false;
        return add_firewall_deny_cidr(ip, prefix_len);
    }
    [[nodiscard]] bool add_firewall_deny_cidr(const char* cidr_lit) {
        if (!cidr_lit) return false;
        return add_firewall_deny_cidr(cstr_as_str(cidr_lit));
    }
    [[nodiscard]] bool add_firewall_deny_cidr_network_order(IPv4AddressBits ip_network_order,
                                                            u8 prefix_len) {
        return add_firewall_deny_cidr(ntohl(ip_network_order), prefix_len);
    }
    [[nodiscard]] bool add_firewall_deny_range(IPv4AddressBits start_ip, IPv4AddressBits end_ip) {
        if (start_ip > end_ip) return false;
        for (::safecpp::range_int<0> i; i < range_int{firewall_deny_range_count}.value(); ++i) {
            const auto& r = firewall_deny_ranges[i.index()];
            if (r.start_ip == start_ip && r.end_ip == end_ip) return true;
        }
        if (firewall_deny_range_count >= kMaxFirewallRules) return false;
        firewall_deny_ranges[firewall_deny_range_count] = {start_ip, end_ip};
        firewall_deny_range_count =
            (range_int{firewall_deny_range_count}.min(range_constant<kMaxFirewallRules>()) +
             range_constant<1>())
                .to<NativeFirewallCount>();
        return true;
    }
    [[nodiscard]] bool add_firewall_deny_range(Str range_lit) {
        IPv4AddressBits start_ip = 0;
        IPv4AddressBits end_ip = 0;
        if (!parse_ipv4_range(range_lit, &start_ip, &end_ip)) return false;
        return add_firewall_deny_range(start_ip, end_ip);
    }
    [[nodiscard]] bool add_firewall_deny_range(const char* range_lit) {
        if (!range_lit) return false;
        return add_firewall_deny_range(cstr_as_str(range_lit));
    }
    [[nodiscard]] bool add_firewall_deny_range_network_order(IPv4AddressBits start_ip_network_order,
                                                             IPv4AddressBits end_ip_network_order) {
        return add_firewall_deny_range(ntohl(start_ip_network_order), ntohl(end_ip_network_order));
    }
    [[nodiscard]] bool remove_firewall_deny_range(IPv4AddressBits start_ip,
                                                  IPv4AddressBits end_ip) {
        if (start_ip > end_ip) return false;
        for (::safecpp::range_int<0> i; i < range_int{firewall_deny_range_count}.value(); ++i) {
            const auto& r = firewall_deny_ranges[i.index()];
            if (r.start_ip != start_ip || r.end_ip != end_ip) continue;
            return erase_firewall_rule(firewall_deny_ranges, &firewall_deny_range_count, i.value());
        }
        return false;
    }
    [[nodiscard]] bool remove_firewall_deny_range(Str range_lit) {
        IPv4AddressBits start_ip = 0;
        IPv4AddressBits end_ip = 0;
        if (!parse_ipv4_range(range_lit, &start_ip, &end_ip)) return false;
        return remove_firewall_deny_range(start_ip, end_ip);
    }
    [[nodiscard]] bool remove_firewall_deny_range(const char* range_lit) {
        if (!range_lit) return false;
        return remove_firewall_deny_range(cstr_as_str(range_lit));
    }
    [[nodiscard]] bool remove_firewall_deny_range_network_order(
        IPv4AddressBits start_ip_network_order, IPv4AddressBits end_ip_network_order) {
        return remove_firewall_deny_range(ntohl(start_ip_network_order),
                                          ntohl(end_ip_network_order));
    }
    [[nodiscard]] bool remove_firewall_deny_cidr(IPv4AddressBits ip, u8 prefix_len) {
        IPv4AddressBits mask = 0;
        if (!try_firewall_cidr_mask(prefix_len, &mask)) return false;
        const IPv4AddressBits net_addr = ip & mask;
        for (::safecpp::range_int<0> i; i < range_int{firewall_deny_cidr_count}.value(); ++i) {
            const auto& r = firewall_deny_cidrs[i.index()];
            if (r.net_addr != net_addr || r.mask != mask) continue;
            return erase_firewall_rule(firewall_deny_cidrs, &firewall_deny_cidr_count, i.value());
        }
        return false;
    }
    [[nodiscard]] bool remove_firewall_deny_cidr(Str cidr_lit) {
        IPv4AddressBits ip = 0;
        u8 prefix_len = 0;
        if (!parse_ipv4_cidr(cidr_lit, &ip, &prefix_len)) return false;
        return remove_firewall_deny_cidr(ip, prefix_len);
    }
    [[nodiscard]] bool remove_firewall_deny_cidr(const char* cidr_lit) {
        if (!cidr_lit) return false;
        return remove_firewall_deny_cidr(cstr_as_str(cidr_lit));
    }
    [[nodiscard]] bool remove_firewall_deny_cidr_network_order(IPv4AddressBits ip_network_order,
                                                               u8 prefix_len) {
        return remove_firewall_deny_cidr(ntohl(ip_network_order), prefix_len);
    }
    void clear_firewall_allow_rules() {
        for (::safecpp::range_int<0> i; i < range_int{firewall_allow_count}.value(); ++i)
            firewall_allow_ips[i.index()] = 0;
        for (::safecpp::range_int<0> i; i < range_int{firewall_allow_cidr_count}.value(); ++i)
            firewall_allow_cidrs[i.index()] = {0, 0};
        for (::safecpp::range_int<0> i; i < range_int{firewall_allow_range_count}.value(); ++i)
            firewall_allow_ranges[i.index()] = {0, 0};
        for (::safecpp::range_int<0> i; i < range_int{firewall_allow_port_count}.value(); ++i)
            firewall_allow_ports[i.index()] = 0;
        firewall_allow_count = 0;
        firewall_allow_cidr_count = 0;
        firewall_allow_range_count = 0;
        firewall_allow_port_count = 0;
    }
    void clear_firewall_deny_rules() {
        for (::safecpp::range_int<0> i; i < range_int{firewall_deny_count}.value(); ++i)
            firewall_deny_ips[i.index()] = 0;
        for (::safecpp::range_int<0> i; i < range_int{firewall_deny_cidr_count}.value(); ++i)
            firewall_deny_cidrs[i.index()] = {0, 0};
        for (::safecpp::range_int<0> i; i < range_int{firewall_deny_range_count}.value(); ++i)
            firewall_deny_ranges[i.index()] = {0, 0};
        for (::safecpp::range_int<0> i; i < range_int{firewall_deny_port_count}.value(); ++i)
            firewall_deny_ports[i.index()] = 0;
        firewall_deny_count = 0;
        firewall_deny_cidr_count = 0;
        firewall_deny_range_count = 0;
        firewall_deny_port_count = 0;
    }
    void clear_firewall_rules() {
        clear_firewall_allow_rules();
        clear_firewall_deny_rules();
    }
    void set_firewall_default_allow(bool allow) { firewall_default_allow = allow; }
    void set_firewall_default_deny() { firewall_default_allow = false; }
    bool firewall_default_is_allow() const { return firewall_default_allow; }

    [[nodiscard]] FirewallDecision firewall_decision(IPv4AddressBits peer_addr,
                                                     u16 peer_port) const {
        return firewall_decision_impl(ntohl(peer_addr), true, peer_port);
    }
    [[nodiscard]] FirewallDecision firewall_decision(IPv4AddressBits peer_addr) const {
        return firewall_decision_impl(ntohl(peer_addr), false, 0);
    }
    [[nodiscard]] FirewallDecision firewall_decision_host(IPv4AddressBits peer_host_addr) const {
        return firewall_decision(htonl(peer_host_addr));
    }
    [[nodiscard]] FirewallDecision firewall_decision_host(IPv4AddressBits peer_host_addr,
                                                          u16 peer_port) const {
        return firewall_decision(htonl(peer_host_addr), peer_port);
    }

    // `peer_addr` must be in network byte order (same as getpeername()).
    // It is converted to packed host-order u32 before matching:
    //   (a << 24) | (b << 16) | (c << 8) | d
    // Address-only overloads ignore port rule tables by design (legacy behavior).
    [[nodiscard]] bool firewall_allows_peer(IPv4AddressBits peer_addr) const {
        const FirewallDecision d = firewall_decision(peer_addr);
        return firewall_decision_is_allow(d);
    }
    [[nodiscard]] bool firewall_allows_peer(IPv4AddressBits peer_addr, u16 peer_port) const {
        const FirewallDecision d = firewall_decision(peer_addr, peer_port);
        return firewall_decision_is_allow(d);
    }
    // Convenience overload for host-order IPv4 callers.
    [[nodiscard]] bool firewall_allows_peer_host(IPv4AddressBits peer_host_addr) const {
        return firewall_allows_peer(htonl(peer_host_addr));
    }
    [[nodiscard]] bool firewall_allows_peer_host(IPv4AddressBits peer_host_addr,
                                                 u16 peer_port) const {
        return firewall_allows_peer(htonl(peer_host_addr), peer_port);
    }

private:
    [[nodiscard]] FirewallDecision firewall_decision_impl(IPv4AddressBits peer_host,
                                                          bool use_port_rules,
                                                          u16 peer_port) const {
        for (::safecpp::range_int<0> i; i < range_int{firewall_deny_count}.value(); ++i) {
            if (firewall_deny_ips[i.index()] == peer_host) return FirewallDecision::DeniedByIp;
        }
        for (::safecpp::range_int<0> i; i < range_int{firewall_deny_cidr_count}.value(); ++i) {
            const auto& r = firewall_deny_cidrs[i.index()];
            if ((peer_host & r.mask) == r.net_addr) return FirewallDecision::DeniedByCidr;
        }
        for (::safecpp::range_int<0> i; i < range_int{firewall_deny_range_count}.value(); ++i) {
            const auto& r = firewall_deny_ranges[i.index()];
            if (peer_host >= r.start_ip && peer_host <= r.end_ip)
                return FirewallDecision::DeniedByRange;
        }
        if (use_port_rules) {
            for (::safecpp::range_int<0> i; i < range_int{firewall_deny_port_count}.value(); ++i) {
                if (firewall_deny_ports[i.index()] == peer_port)
                    return FirewallDecision::DeniedByPort;
            }
        }
        const bool has_allow_rules = firewall_allow_count > 0 || firewall_allow_cidr_count > 0 ||
                                     firewall_allow_range_count > 0 ||
                                     (use_port_rules && firewall_allow_port_count > 0);
        if (!has_allow_rules) {
            return firewall_default_allow ? FirewallDecision::AllowedDefault
                                          : FirewallDecision::DeniedByMissingAllowMatch;
        }
        for (::safecpp::range_int<0> i; i < range_int{firewall_allow_count}.value(); ++i) {
            if (firewall_allow_ips[i.index()] == peer_host) return FirewallDecision::AllowedByIp;
        }
        for (::safecpp::range_int<0> i; i < range_int{firewall_allow_cidr_count}.value(); ++i) {
            const auto& r = firewall_allow_cidrs[i.index()];
            if ((peer_host & r.mask) == r.net_addr) return FirewallDecision::AllowedByCidr;
        }
        for (::safecpp::range_int<0> i; i < range_int{firewall_allow_range_count}.value(); ++i) {
            const auto& r = firewall_allow_ranges[i.index()];
            if (peer_host >= r.start_ip && peer_host <= r.end_ip)
                return FirewallDecision::AllowedByRange;
        }
        if (use_port_rules) {
            for (::safecpp::range_int<0> i; i < range_int{firewall_allow_port_count}.value(); ++i) {
                if (firewall_allow_ports[i.index()] == peer_port)
                    return FirewallDecision::AllowedByPort;
            }
        }
        return FirewallDecision::DeniedByMissingAllowMatch;
    }

    [[nodiscard]] static Str cstr_as_str(const char* s SAFECPP_NUL_TERMINATED) {
        Str result;
        if (!Str::try_make(s, __builtin_strlen(s), &result)) return {};
        return result;
    }

    [[nodiscard]] static bool parse_ipv4_dotted(Str s, IPv4AddressBits* out_ip) {
        if (!s.ptr || !out_ip) return false;
        u8 octets[4]{};
        range_int<0, 4> octet;
        range_int<0, 4> digit_count;
        range_int<0, 256> current;
        for (::safecpp::range_int<0> i; i < s.len.value(); ++i) {
            const char c = s.ptr[i.index()];
            if (c == '.') {
                if (digit_count == 0 || octet == 3) return false;
                octet.at(octets) = current.to<u8>();
                if (!octet.try_set((octet + range_constant<1>()).value())) return false;
                current = {};
                digit_count = {};
                continue;
            }
            range_int<'0', '9' + 1> digit;
            if (!digit.try_set(byte_value(c))) return false;
            if (!digit_count.try_set((digit_count + range_constant<1>()).value()) ||
                !current.try_set((current.scaled_by<10>() + digit - range_constant<'0'>()).value()))
                return false;
        }
        if (digit_count == 0 || octet != 3) return false;
        octets[3] = current.to<u8>();
        *out_ip = range_int{octets[0]}.scaled_by<0x01000000>().to<IPv4AddressBits>() |
                  range_int{octets[1]}.scaled_by<0x00010000>().to<IPv4AddressBits>() |
                  range_int{octets[2]}.scaled_by<0x00000100>().to<IPv4AddressBits>() | octets[3];
        return true;
    }

    [[nodiscard]] static bool parse_ipv4_cidr(Str s, IPv4AddressBits* out_ip, u8* out_prefix_len) {
        if (!s.ptr || !out_ip || !out_prefix_len) return false;
        i64 slash_idx = -1;
        for (::safecpp::range_int<0> i; i < s.len.value(); ++i) {
            if (s.ptr[i.index()] == '/') {
                if (slash_idx != -1) return false;
                slash_idx = i.value();
            }
        }
        range_int<1, 0x7fffffffffffffffLL> slash_pos;
        if (!slash_pos.try_set(slash_idx)) return false;
        const auto prefix_start = slash_pos + range_constant<1>();
        if (prefix_start.value() >= s.len.value()) return false;
        IPv4AddressBits address = 0;
        if (!parse_ipv4_dotted({s.ptr, slash_pos.value()}, &address)) return false;
        range_int<0, 33> prefix;
        for (auto i = ::rut::checked_loop_start(prefix_start.value()); i < s.len.value(); ++i) {
            range_int<'0', '9' + 1> digit;
            if (!digit.try_set(byte_value(s.ptr[i.index()])) ||
                !prefix.try_set((prefix.scaled_by<10>() + digit - range_constant<'0'>()).value()))
                return false;
        }
        *out_ip = address;
        *out_prefix_len = prefix.to<u8>();
        return true;
    }

    [[nodiscard]] static bool parse_ipv4_range(Str s,
                                               IPv4AddressBits* out_start_ip,
                                               IPv4AddressBits* out_end_ip) {
        if (!s.ptr || !out_start_ip || !out_end_ip) return false;
        i64 dash_idx = -1;
        for (::safecpp::range_int<0> i; i < s.len.value(); ++i) {
            if (s.ptr[i.index()] == '-') {
                if (dash_idx != -1) return false;
                dash_idx = i.value();
            }
        }
        range_int<1, 0x7fffffffffffffffLL> dash_pos;
        if (!dash_pos.try_set(dash_idx)) return false;
        const auto second_start = dash_pos + range_constant<1>();
        if (second_start.value() >= s.len.value()) return false;
        IPv4AddressBits first = 0;
        IPv4AddressBits last = 0;
        if (!parse_ipv4_dotted({s.ptr, dash_pos.value()}, &first) ||
            !parse_ipv4_dotted(s.slice(second_start.value(), s.len.value()), &last) || first > last)
            return false;
        *out_start_ip = first;
        *out_end_ip = last;
        return true;
    }

public:
    // Match a request path. Semantics depend on the chosen dispatch
    // (`this->dispatch`), but the default linear-scan dispatch keeps
    // the historical contract: first-match-wins byte-prefix scan,
    // method 0 in a route entry matches any request method, and
    // unmatched requests return nullptr (callers fall back to the
    // default 200 OK handler).
    //
    // `method` is a route method key (0 = any, 1..9 = full HTTP
    // method), or a legacy first-char method byte accepted for
    // hand-built configs. This compatibility wrapper canonicalizes
    // before entering the dispatch hot path.
    const RouteEntry* match(const u8* path_data, u32 path_len, u8 method) const {
        // Reject non-origin-form request targets (asterisk-form `*`,
        // authority-form `host:port`, empty). Origin-form must start
        // with '/'. Done here at dispatch entry so the inner match()
        // functions can assume canonical input shape; the previous
        // per-impl checks (ArtTrie::match, RouteTrie::match) are
        // gone in PR #50 round 6.
        if (path_len == 0 || path_data[0] != '/') return nullptr;

        // Canonicalize once at dispatch entry. The JIT'd function and
        // scalar match() inner functions both consume canonical input,
        // so the canon scan happens exactly once per request
        // regardless of dispatch kind. Convenience wrapper for callers
        // that don't have a parser-produced path_canon (tests,
        // integration helpers); the production hot path goes through
        // match_canonical which skips this scan entirely.
        const Str raw{reinterpret_cast<const char*>(path_data), path_len};
        return match_canonical(canonicalize_request(raw),
                               route_method_key_from_legacy_char(method));
    }

    // Fast path for callers with a pre-canonicalized path. PR #50
    // round 7 (path A): the HTTP parser populates ParsedRequest::path_canon
    // as a free byproduct of the URI SIMD scan, so the production hot
    // path (callbacks_impl.h dispatch) calls this directly and avoids
    // re-scanning the same bytes. Caller MUST guarantee canon shape:
    // no leading '/', no trailing '/', no '?'/'#' bytes.
    //
    // canon.ptr == nullptr is a "no canonical view available" sentinel
    // (parser left path_canon zero-init'd because the URI was not
    // origin-form, or capture_request_metadata couldn't parse). Treat
    // it as a miss so non-origin-form targets cannot fall into a
    // configured "/" catchall. canon.len == 0 with non-null ptr is
    // legitimate (origin-form root "/") and dispatches normally.
    // `method` must be a canonical route method key. Compatibility
    // callers with legacy first-char bytes should use match().
    const RouteEntry* match_canonical(Str canon, u8 method) const {
        return match_canonical(canon, method, nullptr, nullptr, 0);
    }

    const RouteEntry* match_canonical(Str canon,
                                      u8 method,
                                      RouteParam* out_params,
                                      u32* out_param_count,
                                      u32 out_param_cap,
                                      Str host = {}) const {
        if (out_param_count) *out_param_count = 0;
        if (canon.ptr == nullptr) return nullptr;
        if (host_scope_count != 0 && host.len.value() != 0) {
            i64 winner = kMaxHostScopes;
            i64 score = 0;
            for (::safecpp::range_int<0> i; i < range_int{host_scope_count}.value(); ++i) {
                const auto& scope = host_scopes[i.index()];
                const i64 kScore = route_host_match_score({scope.name, scope.length}, host);
                if (kScore <= score) continue;
                const u16 kIndex = dispatch_kind_ == DispatchKind::ArtJit
                                       ? scope.art[0].match_canonical_key(canon, method)
                                       : scope.segments[0].match_key(canon, method);
                if (kIndex < route_count) {
                    winner = i.value();
                    score = kScore;
                }
            }
            if (winner != range_constant<kMaxHostScopes>().value()) {
                const auto& scope = host_scopes[winner];
                const u16 kIndex =
                    dispatch_kind_ == DispatchKind::ArtJit
                        ? scope.art[0].match_canonical_key(canon, method)
                        : scope.segments[0].match_key(
                              canon, method, out_params, out_param_count, out_param_cap);
                return kIndex < route_count ? &routes[kIndex] : nullptr;
            }
        }
        u16 idx;
        switch (dispatch_kind_) {
            case DispatchKind::ArtJit: {
                u32 physical_length;
                physical_length = 0;
                idx = art_jit_fn_ && canon.len.to(&physical_length)
                          ? art_jit_fn_(canon.ptr, physical_length, method)
                          : art_state.match_canonical_key(canon, method);
                break;
            }
            case DispatchKind::SegmentTrie:
                idx = trie.match_key(canon, method, out_params, out_param_count, out_param_cap);
                break;
            default:
                __builtin_unreachable();
        }
        if (idx >= route_count) return nullptr;  // covers TrieNode::kInvalidRoute
        return &routes[idx];
    }

private:
    // ART is byte-prefix based and cannot interpret `:param` segments, so
    // reject dynamic routes there. SegmentTrie supports dynamic segments
    // and request-time capture.
    bool dispatch_accepts_path_shape(const char* path) const;

    bool param_count_fits(const char* path) const;

public:
    // Owning cold indexes are deliberately last and excluded from compiler
    // metadata rollback snapshots and native serialization. Metadata population
    // never modifies them; route registration builds them afterward.
    HostScope host_scopes[kMaxHostScopes];
    // Runtime sidecar ownership is outside metadata snapshots and native payloads.
    static_assert(BackendSelectionState::kMaxUpstreams == kMaxUpstreams,
                  "BackendSelectionState::kMaxUpstreams must match RouteConfig::kMaxUpstreams");
    mutable MappedArray<BackendSelectionState> backend_selection{};
    [[nodiscard]] bool prepare_backend_selection() const {
        return backend_selection.init(kMaxShards).has_value();
    }
    [[nodiscard]]
    u32 metadata_snapshot_size() const {
        return range_constant<sizeof(RouteConfigMetadata)>().to<decltype(route_count)>();
    }
};

inline bool route_requires_response_read_timeout_preflight_close(const RouteEntry* route,
                                                                 const RouteConfig* config) {
    if (route == nullptr) return false;
    if (route->forward_preflight_mode == ForwardPreflightMode::None &&
        route->preflight_forward_policy_bundle_id == 0)
        return false;
    if (!forward_preflight_mode_valid(route->forward_preflight_mode) ||
        route->forward_preflight_mode != ForwardPreflightMode::EagerDirect ||
        route->preflight_forward_policy_bundle_id == 0)
        return true;
    const u16 id = route->preflight_forward_policy_bundle_id;
    if (config == nullptr || !config->policy_bundle_id_is_valid(id)) return true;
    const auto& bundle = config->policy_bundles[::rut::one_based_index(id)];
    // A forged route marker that points at a legacy zero-duration bundle is
    // invalid too. Both valid metadata and every invalid shape use the same
    // zero-byte close boundary.
    if (!response_read_timeout_seconds_valid(bundle.response_read_timeout_seconds)) return true;
    return true;
}

}  // namespace rut
