#pragma once

#include "rut/common/checked_arithmetic.h"
#include "rut/common/range_int.h"
#include "rut/common/types.h"

// Rate-limit metering-key spec — the description of a route's "counting unit".
// Lives in common/ so both the compiler IR layers (AST → HIR →
// MIR → RIR) and the runtime can carry it. The runtime-side value extraction
// lives in runtime/rate_limit_key.h, which includes this header.

namespace rut {

enum class RateLimitKeyKind : u8 {
    Ip = 0,  // client source address (default when no components are given)
    Header,  // request header value      — name = header name
    Query,   // query-string parameter    — name = param name
    Cookie,  // cookie value              — name = cookie name
    Param,   // route/path parameter      — name = param name
};

// One component of a composite key. `name` is an inline buffer (so the spec is a
// trivially-copyable POD with no external lifetime — safe across RCU config
// swaps and trivial to thread through the IR); unused for Ip.
struct RateLimitKeyComponent {
    static constexpr u32 kMaxName = 32;
    RateLimitKeyKind kind = RateLimitKeyKind::Ip;
    u8 name_len = 0;
    char name[kMaxName] = {};

    [[nodiscard]] bool set_name(const char* s, i64 n) {
        range_int<0, __int128_t{kMaxName} + 1> checked;
        if (!checked.try_set(n) || (n != 0 && s == nullptr)) return false;
        name_len = checked.to<u8>();
        if (checked.value() != 0) __builtin_memmove(name, s, checked.to_u64());
        return true;
    }
};

static constexpr u32 kMaxRateLimitKeyComponents = 4;

// A whole metering key: the ordered component list + its length. A POD with an
// inline array, so default copy/move are memberwise (array included) — IR layers
// with hand-written special members copy it in one line.
struct RateLimitKeySpec {
    RateLimitKeyComponent comps[kMaxRateLimitKeyComponents];
    u8 count = 0;

    [[nodiscard]] bool add(RateLimitKeyKind kind, const char* name, i64 name_len) {
        range_int<0, kMaxRateLimitKeyComponents> slot;
        if (!slot.try_set(count)) return false;
        if (kind == RateLimitKeyKind::Ip && name_len != 0) return false;
        RateLimitKeyComponent component{};
        component.kind = kind;
        if (kind != RateLimitKeyKind::Ip && !component.set_name(name, name_len)) return false;
        slot.at(comps) = component;
        count = (slot + range_constant<1>()).to<u8>();
        return true;
    }
};

// Where a rule applies. Shard (default): each per-core shard enforces the rule
// independently — fast, no coordination, but a client spread across shards gets
// up to limit × shard_count (SO_REUSEPORT hashes connections by 4-tuple, so a
// client's connections fan out). Global: a process-shared budget via
// GlobalRateLimiter (all shards advance the same slot; colliding keys share it).
enum class RateLimitScope : u8 {
    Shard = 0,
    Global,
};

// One token-bucket (GCRA) rate-limit rule, metered by `key`, applied at `scope`.
// `max` tokens refill per `window_sec`; `burst` is the bucket capacity (max
// instantaneous burst; defaults to `max` so an idle client may spend a whole
// window at once, but never the fixed-window 2× boundary doubling). The runtime
// uses the precomputed GCRA params (`emit_interval_us`, `tau_us`) — derived once
// here, so the hot path needs no division. A route can stack several rules (one
// per @rateLimit) — a request must pass them all (e.g. an anonymous per-IP cap
// and a higher per-API-key cap coexist).
struct RateLimitRule {
    i64 max = 0;         // tokens per window (steady rate = max / window_sec)
    i64 window_sec = 0;  // refill window
    i64 burst = 0;       // bucket capacity; add_rule's 0 input is stored canonically as max
    RateLimitScope scope = RateLimitScope::Shard;
    u64 emit_interval_us = 0;  // µs between tokens (0 = rule disabled)
    u64 tau_us = 0;            // burst tolerance, in µs
    RateLimitKeySpec key{};
};

[[nodiscard]] constexpr bool rate_limit_u128_to_u64(__int128_t value, u64* out) {
    constexpr __int128_t kMaxU64 = UINT64_MAX;
    if (out == nullptr || value < 0 || value > kMaxU64) return false;
    u64 converted = 0;
    if (add_overflow(value, __int128_t{0}, &converted)) return false;
    *out = converted;
    return true;
}

// Rate-limit GCRA arithmetic is precomputed during configuration. Keep the
// interval exact (ceil rather than floor) so a configured window is never
// shortened, and reject a burst whose tolerance cannot be represented in u64.
using PositiveRateLimitValue = range_int<1, kI64ExclusiveEnd>;

[[nodiscard]] constexpr u64 rate_limit_emit_interval_us(PositiveRateLimitValue max,
                                                        PositiveRateLimitValue window_sec) {
    constexpr __int128_t kMicrosPerSecond = 1000000;
    __int128_t micros = 0;
    __int128_t numerator = 0;
    if (!try_product(window_sec.value(), kMicrosPerSecond, &micros) ||
        !try_sum(micros, (max - range_constant<1>()).value(), &numerator))
        return 0;
    __int128_t quotient = 0;
    const __int128_t divisor = max.value();
    if (!try_signed_divide(numerator, divisor, &quotient)) return 0;
    u64 result = 0;
    return rate_limit_u128_to_u64(quotient, &result) ? result : 0;
}

[[nodiscard]] constexpr u64 rate_limit_emit_interval_us(i64 max, i64 window_sec) {
    PositiveRateLimitValue checked_max;
    PositiveRateLimitValue checked_window;
    if (!checked_max.try_set(max) || !checked_window.try_set(window_sec)) return 0;
    return rate_limit_emit_interval_us(checked_max, checked_window);
}

// The nonnegative i64 predecessor times any u64 emit interval fits signed
// i128. Only the final u64 tolerance boundary can refuse the exact product.
[[nodiscard]] constexpr bool rate_limit_tolerance_us(PositiveRateLimitValue capacity,
                                                     u64 emit,
                                                     u64* out) {
    const auto intervals = capacity - range_constant<1>();
    const __int128_t wide_intervals = intervals.value();
    __int128_t tolerance = 0;
    if (mul_overflow(wide_intervals, emit, &tolerance)) return false;
    return rate_limit_u128_to_u64(tolerance, out);
}

[[nodiscard]] inline bool rate_limit_params_representable(i64 max, i64 window_sec, i64 burst) {
    if (max < 0 || window_sec < 0 || burst < 0) return false;
    if (max == 0 || window_sec == 0) return true;  // disabled rule
    PositiveRateLimitValue capacity;
    if (!capacity.try_set(burst == 0 ? max : burst)) return false;
    const u64 emit = rate_limit_emit_interval_us(max, window_sec);
    if (emit == 0) return false;
    u64 tolerance = 0;
    return rate_limit_tolerance_us(capacity, emit, &tolerance);
}

static constexpr u32 kMaxRateLimitRules = 4;

// The ordered rule list for a route + its length. POD (inline arrays) → one-line
// memberwise copy through the IR.
struct RateLimitRuleSet {
    RateLimitRule rules[kMaxRateLimitRules];
    u8 count = 0;

    // Append a rule; returns its index, or -1 if full. `burst == 0` defaults the
    // bucket capacity to `max`. Precomputes the GCRA params so the hot path is
    // division-free: emit = ceil(window/max) (µs per token), tau = (burst-1)·emit.
    [[nodiscard]] i64 add_rule(i64 max,
                               i64 window_sec,
                               i64 burst = 0,
                               RateLimitScope scope = RateLimitScope::Shard) {
        range_int<0, kMaxRateLimitRules> slot;
        if (!slot.try_set(count)) return -1;
        if (!rate_limit_params_representable(max, window_sec, burst)) return -1;
        const i64 capacity = burst == 0 ? max : burst;
        const u64 emit = rate_limit_emit_interval_us(max, window_sec);
        u64 tolerance = 0;
        if (emit != 0) {
            PositiveRateLimitValue positive_capacity;
            if (!positive_capacity.try_set(capacity) ||
                !rate_limit_tolerance_us(positive_capacity, emit, &tolerance))
                return -1;
        }
        RateLimitRule& r = slot.at(rules);
        r.max = max;
        r.window_sec = window_sec;
        r.burst = capacity;
        r.scope = scope;
        r.key = RateLimitKeySpec{};
        r.emit_interval_us = emit;
        r.tau_us = tolerance;
        count = (slot + range_constant<1>()).to<u8>();
        return slot.value();
    }
};

// True if any rule keys on a component that can ONLY be read from the request
// buffer (header / cookie). A caller that cannot supply a request buffer — e.g.
// an HTTP/2 request whose HTTP/1 synthesis overflowed its scratch buffer — must
// reject rather than meter with an empty buffer, which would extract every such
// component as empty and collapse distinct callers into one shared bucket.
// IP and route-param keys don't read the buffer; query keys may fall back to a
// separately-supplied request path (RateLimitKeyInput::path) only when its
// producer marks that path trusted (for example a validated HTTP/2 :path).
inline bool rate_limit_needs_req_buf(const RateLimitRuleSet& rs) {
    range_int<0, __int128_t{kMaxRateLimitRules} + 1> rule_count;
    if (!rule_count.try_set(rs.count)) return true;
    range_int<0, __int128_t{kMaxRateLimitRules} + 1> i;
    while (i < rule_count.value()) {
        range_int<0, kMaxRateLimitRules> slot;
        if (!slot.try_set(i.value())) return true;
        const RateLimitKeySpec& k = slot.at(rs.rules).key;
        range_int<0, __int128_t{kMaxRateLimitKeyComponents} + 1> component_count;
        if (!component_count.try_set(k.count)) return true;
        range_int<0, __int128_t{kMaxRateLimitKeyComponents} + 1> j;
        while (j < component_count.value()) {
            range_int<0, kMaxRateLimitKeyComponents> component;
            if (!component.try_set(j.value())) return true;
            switch (component.at(k.comps).kind) {
                case RateLimitKeyKind::Header:
                case RateLimitKeyKind::Cookie:
                    return true;
                default:
                    break;
            }
            if (!j.try_set_at_most(j + range_constant<1>(), component_count)) return true;
        }
        if (!i.try_set_at_most(i + range_constant<1>(), rule_count)) return true;
    }
    return false;
}

}  // namespace rut
