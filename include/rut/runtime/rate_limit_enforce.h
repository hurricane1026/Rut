#pragma once

#include "rut/common/range_int.h"
#include "rut/common/rate_limit_key_spec.h"  // RateLimitRule(Set), RateLimitScope, kMax…
#include "rut/common/types.h"
#include "rut/runtime/format_integer.h"
#include "rut/runtime/rate_limit.h"      // RateLimiter, GlobalRateLimiter
#include "rut/runtime/rate_limit_key.h"  // rate_limit_key, RateLimitKeyInput
#include "safecpp/checked_index_range.h"

// Shared @rateLimit enforcement. Factored out of the HTTP/1 dispatch so the
// HTTP/2 path enforces the same rules against the same per-shard buckets — a
// route protected with @rateLimit must meter and 429 identically over h1 and h2
// (otherwise a client can bypass the limit by negotiating ALPN h2 / h2c).

namespace rut {

[[nodiscard]] inline i64 rate_limit_retry_after_value(u64 wait_us, char* out) {
    const auto quotient = bounded_quotient<1'000'000>(wait_us);
    const auto remainder = bounded_remainder<1'000'000>(wait_us);
    range_int<0, __int128_t{UINT64_MAX / 1'000'000} + 2> seconds;
    if (!seconds.try_set(quotient.value())) return 0;
    if (remainder != 0) {
        const auto next = seconds + range_constant<1>();
        if (!seconds.try_set(next.value())) return 0;
    }
    char scratch[20];
    const Str digits = format_unsigned_integer(seconds.to_u64(), scratch);
    range_int<1, 21> length;
    if (!length.try_set(digits.len.value())) return 0;
    __builtin_memcpy(out, digits.ptr, length.to_u64());
    return length.value();
}

inline bool rate_limit_reason_precedes(RateLimitRejectReason a, RateLimitRejectReason b) {
    auto rank = [](RateLimitRejectReason r) -> u8 {
        switch (r) {
            case RateLimitRejectReason::MissingSemanticId:
                return 6;
            case RateLimitRejectReason::MissingGlobal:
                return 5;
            case RateLimitRejectReason::StateOverflow:
                return 4;
            case RateLimitRejectReason::ShardCollision:
                return 3;
            case RateLimitRejectReason::Budget:
                return 2;
            case RateLimitRejectReason::None:
                return 0;
        }
        return 0;
    };
    return rank(a) > rank(b);
}

inline u32 rate_limit_reason_index(RateLimitRejectReason reason) {
    switch (reason) {
        case RateLimitRejectReason::Budget:
            return 0;
        case RateLimitRejectReason::ShardCollision:
            return 1;
        case RateLimitRejectReason::StateOverflow:
            return 2;
        case RateLimitRejectReason::MissingGlobal:
        case RateLimitRejectReason::MissingSemanticId:
        case RateLimitRejectReason::None:
            return 0;
    }
    return 0;
}

inline RateLimitDecision rate_limit_decision_with_limiters(RateLimiter& rate_limiter,
                                                           GlobalRateLimiter* global_rate_limiter,
                                                           const RateLimitRuleSet& rules,
                                                           const u64* rate_limit_ids,
                                                           const RateLimitKeyInput& key_in,
                                                           u64 now_us) {
    RateLimitDecision out{};
    if (rules.count == 0) return out;
    if (rate_limit_ids == nullptr) {
        out.allowed = false;
        out.retry_known = false;
        out.reject_reason = RateLimitRejectReason::MissingSemanticId;
        return out;
    }
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> ri; ri < rules.count; ++ri) {
        if (rules.rules[ri.index()].emit_interval_us != 0 && rate_limit_ids[ri.index()] == 0) {
            out.allowed = false;
            out.retry_known = false;
            out.reject_reason = RateLimitRejectReason::MissingSemanticId;
            return out;
        }
    }
    if (global_rate_limiter == nullptr) {
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> ri; ri < rules.count; ++ri) {
            if (rules.rules[ri.index()].scope == RateLimitScope::Global &&
                rules.rules[ri.index()].emit_interval_us != 0) {
                out.allowed = false;
                out.retry_known = false;
                out.reject_reason = RateLimitRejectReason::MissingGlobal;
                return out;
            }
        }
    }
    for (::safecpp::range_int<0, UINT32_MAX + 1LL> ri; ri < rules.count; ++ri) {
        const RateLimitRule& rule = rules.rules[ri.index()];
        if (rule.emit_interval_us == 0) continue;
        const u32 scope = rule.scope == RateLimitScope::Global ? 1u : 0u;
        range_int<0, kMaxRateLimitRules> evaluated;
        if (!evaluated.try_set(out.rules_evaluated_by_scope[scope]))
            RUT_TRAP("rate-limit evaluation count exceeds rule capacity");
        out.rules_evaluated_by_scope[scope] = (evaluated + range_constant<1>()).to<u8>();
        u64 key = 0;
        if (!try_rate_limit_key(
                rate_limit_ids[ri.index()], rule.key.comps, rule.key.count, key_in, &key)) {
            out.allowed = false;
            out.retry_known = false;
            out.reject_reason = RateLimitRejectReason::MissingSemanticId;
            return out;
        }
        const RateLimitDecision current =
            rule.scope == RateLimitScope::Global
                ? global_rate_limiter->allow_key_detailed(
                      key, rule.emit_interval_us, rule.tau_us, now_us)
                : rate_limiter.allow_key_detailed(key, rule.emit_interval_us, rule.tau_us, now_us);
        if (current.next_wait_us > out.next_wait_us) out.next_wait_us = current.next_wait_us;
        if (!current.retry_known) out.retry_known = false;
        if (!current.allowed) {
            const u32 reason = rate_limit_reason_index(current.reject_reason);
            range_int<0, kMaxRateLimitRules> rejected;
            if (!rejected.try_set(out.rules_rejected_by_scope_reason[scope][reason]))
                RUT_TRAP("rate-limit rejection count exceeds rule capacity");
            out.rules_rejected_by_scope_reason[scope][reason] =
                (rejected + range_constant<1>()).to<u8>();
            out.allowed = false;
            if (out.reject_reason == RateLimitRejectReason::None ||
                rate_limit_reason_precedes(current.reject_reason, out.reject_reason))
                out.reject_reason = current.reject_reason;
        }
    }
    return out;
}

inline bool rate_limit_exceeded_with_limiters(RateLimiter& rate_limiter,
                                              GlobalRateLimiter* global_rate_limiter,
                                              const RateLimitRuleSet& rules,
                                              const u64* rate_limit_ids,
                                              const RateLimitKeyInput& key_in,
                                              u64 now_us) {
    return !rate_limit_decision_with_limiters(
                rate_limiter, global_rate_limiter, rules, rate_limit_ids, key_in, now_us)
                .allowed;
}

// Returns true if the request exceeds any of the route's stacked rate-limit
// rules (the caller answers 429). A route may stack several rules; the request
// must pass every one, each metered by its own key tuple. All active rules are
// evaluated: conforming rules consume budget even if another rule rejects the
// request. Rejected GCRA rules do not advance their own timestamp; no rule is
// refunded. Missing required shared state is a preflight failure, not a metered
// request attempt. The limiter is
// per-shard (one thread each), so the loop-owned table needs no atomics. Both
// dispatch paths run on the same shard thread and use the same Loop-owned
// limiter instance. Global-scope rules go to the
// process-shared GlobalRateLimiter. An active global rule without that shared
// instance fails closed (429) before any rule consumes budget. Disabled global
// rules need no instance.
template <typename Loop>
RateLimitDecision rate_limit_decision(Loop* loop,
                                      const RateLimitRuleSet& rules,
                                      const u64* rate_limit_ids,
                                      const RateLimitKeyInput& key_in,
                                      u64 now_us) {
    GlobalRateLimiter* grl = nullptr;
    if constexpr (requires { loop->global_rl; }) grl = loop->global_rl;
    return rate_limit_decision_with_limiters(
        loop->rate_limiter, grl, rules, rate_limit_ids, key_in, now_us);
}

template <typename Loop>
bool rate_limit_exceeded(Loop* loop,
                         const RateLimitRuleSet& rules,
                         const u64* rate_limit_ids,
                         const RateLimitKeyInput& key_in,
                         u64 now_us) {
    return !rate_limit_decision(loop, rules, rate_limit_ids, key_in, now_us).allowed;
}

}  // namespace rut
