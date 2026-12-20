#pragma once

#include "rut/common/byte_span.h"
#include "rut/common/checked_arithmetic.h"
#include "rut/common/checked_index_range.h"
#include "rut/common/forward_target.h"
#include "rut/common/range_int.h"
#include "rut/common/trap.h"
#include "rut/common/types.h"
#include "rut/runtime/access_log.h"
#include "rut/runtime/access_log_live_producer.h"
#include "rut/runtime/callbacks.h"
#include "rut/runtime/callbacks_h1_tls.h"
#include "rut/runtime/callbacks_h2.h"
#include "rut/runtime/chunked_parser.h"
#include "rut/runtime/connection.h"
#include "rut/runtime/connection_base.h"
#include "rut/runtime/connection_capacity.h"
#include "rut/runtime/consistent_hash.h"
#include "rut/runtime/format_integer.h"
#include "rut/runtime/http_cache_connection.h"
#include "rut/runtime/http_parser.h"
#include "rut/runtime/io_event.h"
#include "rut/runtime/jit_dispatch.h"
#include "rut/runtime/prometheus.h"
#include "rut/runtime/rate_limit.h"
#include "rut/runtime/rate_limit_enforce.h"
#include "rut/runtime/response_read_deadline.h"
#include "rut/runtime/route_table.h"
#include "rut/runtime/simd/simd.h"
#include "rut/runtime/slice_pool.h"  // SlicePool::kSliceSize (terminate reassembly cap)
#include "rut/runtime/timer_wheel.h"
#include "rut/runtime/tls_iouring.h"  // tls_fill_output / TlsFill for the io_uring-TLS proxy path
#include "rut/runtime/traffic_capture.h"
#include "rut/runtime/upstream_pool.h"
#include "rut/runtime/ws_handshake.h"
#include "rut/runtime/ws_terminate.h"  // ws_inspect for terminate-mode tunnels
#include <ctime>
#include <utility>

#include <arpa/inet.h>
#include <errno.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

namespace rut {
inline void release_completed_jit_json(Connection& conn) {
    conn.json_arena.destroy();
    conn.jit_response_body = {};
    conn.jit_response_body_valid = false;
}

// --- Upstream backend selection + passive health (circuit breaking) ---
//
// Shards are share-nothing — one OS thread each — so per-shard state lives in
// thread_local tables: no atomics, no cross-shard contention (same rationale as
// the thread_local parse cache). Two tables, indexed by upstream_id (and backend
// index): a round-robin cursor, and a passive-health record per backend.
//
// Passive circuit breaking: after kBackendFailThreshold consecutive connect
// failures a backend is ejected for kBackendEjectCooldownUs; selection skips
// ejected backends. A successful connect clears the record.
inline constexpr u16 kBackendFailThreshold = 3;
inline constexpr u64 kBackendEjectCooldownUs = 5'000'000;  // 5s

// Counters above a newly lowered threshold stay unchanged. Store only a
// checked next value; the compact per-backend representation stays native.
template <detail::RangeSource Counter, i64 Begin, __int128_t End>
    requires(sizeof(Counter) < sizeof(i64))
inline void advance_health_counter(Counter* counter, range_int<Begin, End> threshold) {
    auto count = range_int{*counter};
    if (count >= threshold.value()) return;
    if (!count.try_set_at_most(count + range_constant<1>(), threshold))
        RUT_TRAP("backend health counter exceeds its stored domain");
    *counter = count.template to<Counter>();
}

struct BackendHealth {
    u16 fails;           // consecutive connect failures
    u64 eject_until_us;  // passively ejected while now < this (0 = healthy)
    bool passive_down;   // explicit verdict: active recovery or reload only
    u8 passive_tcp_failures;
    u8 passive_timeouts;
    u8 passive_http_failures;
    u8 passive_successes;
    bool active_down;  // active verdict has no timed expiry
    u8 active_failures;
    u8 active_successes;
    i16 active_tcp_failures;
    i16 active_timeouts;
    i16 active_http_failures;
    bool active_initial_success;
};

// thread_local health table. Returns a mutable ref, or nullptr if indices are
// out of range (caller then treats the backend as always-healthy).
inline BackendHealth* backend_health(u16 upstream_id, u32 backend_idx) {
    static thread_local BackendHealth health[RouteConfig::kMaxUpstreams]
                                            [UpstreamTarget::kMaxBackends] = {};
    if (upstream_id >= RouteConfig::kMaxUpstreams || backend_idx >= UpstreamTarget::kMaxBackends)
        return nullptr;
    return &health[upstream_id][backend_idx];
}

inline bool backend_ejected(u16 upstream_id, u32 backend_idx, u64 now_us) {
    const BackendHealth* h = backend_health(upstream_id, backend_idx);
    if (h == nullptr) return false;
    // Active ejection has no timed expiry. A success streak clears it independently
    // of the passive cooldown, even when the health-check interval is longer.
    return h->active_down || h->passive_down || now_us < h->eject_until_us;
}

// Record the outcome of a connect attempt to (upstream_id, backend_idx).
// On success: clear the record. On failure: bump the consecutive-failure count
// and eject the backend once it crosses the threshold.
inline void record_backend_result(u16 upstream_id, u32 backend_idx, bool success, u64 now_us) {
    BackendHealth* h = backend_health(upstream_id, backend_idx);
    if (h == nullptr) return;
    if (success) {
        h->fails = 0;
        h->eject_until_us = 0;
        return;
    }
    advance_health_counter(&h->fails, range_constant<0xffff>());
    if (h->fails >= kBackendFailThreshold) {
        u64 eject_until = 0;
        h->eject_until_us =
            add_overflow(now_us, kBackendEjectCooldownUs, &eject_until) ? ~u64{0} : eject_until;
    }
}

enum class PassiveHealthOutcome : u8 { TcpFailure, Timeout, HttpFailure, Success };

inline void record_passive_health_result(u16 uid,
                                         u32 backend,
                                         const PassiveHealthPolicy& policy,
                                         PassiveHealthOutcome outcome) {
    auto* h = backend_health(uid, backend);
    if (!h || !policy.enabled || !policy.valid()) return;
    if (outcome == PassiveHealthOutcome::Success) {
        advance_health_counter(&h->passive_successes, range_int{policy.successes});
        h->passive_tcp_failures = h->passive_timeouts = h->passive_http_failures = 0;
        return;  // Business traffic cannot re-enable a latched target.
    }
    h->passive_successes = 0;
    u8* counter = &h->passive_tcp_failures;
    u8 threshold = policy.tcp_failures;
    if (outcome == PassiveHealthOutcome::Timeout) {
        counter = &h->passive_timeouts;
        threshold = policy.timeouts;
    } else if (outcome == PassiveHealthOutcome::HttpFailure) {
        counter = &h->passive_http_failures;
        threshold = policy.http_failures;
    }
    if (!threshold) return;
    advance_health_counter(counter, range_int{threshold});
    if (*counter >= threshold) {
        // A newly latched passive verdict starts active recovery from scratch.
        // Successes observed before this transition must not satisfy the active
        // recovery streak for the newly ejected endpoint.
        if (!h->passive_down) h->active_successes = 0;
        h->passive_down = true;
    }
}

inline const PassiveHealthPolicy* passive_health_policy(const RouteConfig* config, u16 uid) {
    if (!config || uid >= config->upstream_count) return nullptr;
    return &config->upstreams[uid].passive_health;
}

template <typename Loop>
inline bool current_health_generation(Loop* loop, const RouteConfig* pinned) {
    if constexpr (requires { loop->config_ptr; }) {
        const RouteConfig* current = pinned_config_ptr(loop->config_ptr);
        return !current || !pinned || current == pinned;
    }
    return true;
}

template <typename Loop>
inline bool admit_passive_health_result(Loop* loop, const RouteConfig* pinned, u16 uid) {
    if constexpr (requires { loop->config_ptr; }) {
        const RouteConfig* current = pinned_config_ptr(loop->config_ptr);
        if (pinned && current != pinned) {
            const bool kOldPassive =
                uid < pinned->upstream_count && (pinned->upstreams[uid].passive_health.enabled ||
                                                 pinned->upstreams[uid].failover_mask != 0);
            const bool kCurrentStrict =
                current && uid < current->upstream_count &&
                (current->upstreams[uid].failover_mask != 0 ||
                 current->upstreams[uid].minimum_healthy_weight_percent != 0 ||
                 current->upstreams[uid].passive_health.enabled ||
                 current->upstreams[uid].hc_require_initial_success);
            if (kOldPassive || kCurrentStrict) return false;
        }
    }
    return true;
}

template <typename Loop>
inline void record_passive_connect_result(Loop* loop,
                                          const RouteConfig* config,
                                          Connection& conn,
                                          i32 result) {
    if constexpr (requires { loop->live_dns_target(config, conn.upstream_idx); })
        if (loop->live_dns_target(config, conn.upstream_idx)) return;
    if (!admit_passive_health_result(loop, config, conn.upstream_idx)) return;
    const auto* policy = passive_health_policy(config, conn.upstream_idx);
    if (policy && policy->enabled) {
        if (result == -ECANCELED) return;
        if (result < 0)
            record_passive_health_result(conn.upstream_idx,
                                         conn.upstream_backend_idx,
                                         *policy,
                                         result == -ETIMEDOUT ? PassiveHealthOutcome::Timeout
                                                              : PassiveHealthOutcome::TcpFailure);
        return;  // TCP connect is not an HTTP success.
    }
    record_backend_result(
        conn.upstream_idx, conn.upstream_backend_idx, result >= 0, monotonic_us());
}

template <typename Loop>
inline void record_passive_response_status(Loop* loop,
                                           const RouteConfig* config,
                                           Connection& conn,
                                           u16 status) {
    if (status < 200 || status > 599 || conn.passive_response_episode == conn.upstream_episode ||
        !admit_passive_health_result(loop, config, conn.upstream_idx))
        return;
    const auto* policy = passive_health_policy(config, conn.upstream_idx);
    if (!policy || !policy->enabled) return;
    conn.passive_response_episode = conn.upstream_episode;
    if (PassiveHealthPolicy::contains(policy->healthy_statuses, status))
        record_passive_health_result(
            conn.upstream_idx, conn.upstream_backend_idx, *policy, PassiveHealthOutcome::Success);
    else if (PassiveHealthPolicy::contains(policy->unhealthy_statuses, status))
        record_passive_health_result(conn.upstream_idx,
                                     conn.upstream_backend_idx,
                                     *policy,
                                     PassiveHealthOutcome::HttpFailure);
}

template <typename Loop>
inline void record_passive_timeout(Loop* loop, Connection& conn) {
    const Http2Conn* h2 = resolve_h2(loop, conn);
    const RouteConfig* health_config =
        h2 ? h2->async_cfg.config_ptr() : conn.request_config.config_ptr();
    const auto* passive = passive_health_policy(health_config, conn.upstream_idx);
    if (passive && passive->enabled && conn.upstream_fd >= 0 && !conn.proxy_resp_started &&
        conn.passive_timeout_episode != conn.upstream_episode &&
        admit_passive_health_result(loop, health_config, conn.upstream_idx)) {
        conn.passive_timeout_episode = conn.upstream_episode;
        record_passive_health_result(
            conn.upstream_idx, conn.upstream_backend_idx, *passive, PassiveHealthOutcome::Timeout);
    }
}

// Active verdicts use consecutive probe outcomes and stay in force until the
// opposite threshold is reached. Business connects update only passive state.
inline void record_active_probe_result(u16 upstream_id,
                                       u32 backend_idx,
                                       ActiveProbeOutcome outcome,
                                       [[maybe_unused]] u64 now_us,
                                       ActiveHealthThresholds thresholds = {}) {
    // Active verdicts have no timed expiry.
    BackendHealth* h = backend_health(upstream_id, backend_idx);
    if (h == nullptr) return;
    if (outcome == ActiveProbeOutcome::Healthy) {
        h->active_failures = 0;
        h->active_tcp_failures = h->active_timeouts = h->active_http_failures = 0;
        advance_health_counter(&h->active_successes, range_int{thresholds.successes});
        if (h->active_successes >= thresholds.successes) {
            h->active_down = false;
            h->active_initial_success = true;
            h->passive_down = false;
            h->passive_tcp_failures = h->passive_timeouts = h->passive_http_failures = 0;
            h->passive_successes = 0;
        }
        h->fails = 0;
        h->eject_until_us = 0;
        return;
    }
    if (thresholds.classified()) {
        i16* counter = &h->active_tcp_failures;
        i16 threshold = thresholds.tcp_failures;
        if (outcome == ActiveProbeOutcome::Timeout) {
            counter = &h->active_timeouts;
            threshold = thresholds.timeouts;
        } else if (outcome == ActiveProbeOutcome::Http) {
            counter = &h->active_http_failures;
            threshold = thresholds.http_failures;
        }
        if (!threshold) return;
        h->active_successes = 0;
        advance_health_counter(counter, range_int{threshold});
        if (*counter >= threshold) h->active_down = true;
        return;
    }
    h->active_successes = 0;
    advance_health_counter(&h->active_failures, range_int{thresholds.failures});
    if (h->active_failures >= thresholds.failures) h->active_down = true;
    advance_health_counter(&h->fails, range_constant<0xffff>());
}

inline void record_active_probe_result(u16 upstream_id,
                                       u32 backend_idx,
                                       bool healthy,
                                       u64 now_us,
                                       ActiveHealthThresholds thresholds = {}) {
    record_active_probe_result(
        upstream_id,
        backend_idx,
        healthy ? ActiveProbeOutcome::Healthy : ActiveProbeOutcome::Transport,
        now_us,
        thresholds);
}

// In-flight guard for active probes: at most one outstanding probe per
// (upstream, backend). A health endpoint that accepts but never responds keeps
// its probe Connection alive until keepalive_timeout; without this guard every
// due sweep would launch ANOTHER probe for the same backend, accumulating probe
// Connection slots without bound and eventually starving real client accepts.
// Per-shard thread_local — same rationale as BackendHealth / rr_cursor.
inline bool* probe_in_flight_slot(u16 upstream_id, u32 backend_idx) {
    static thread_local bool in_flight[RouteConfig::kMaxUpstreams][UpstreamTarget::kMaxBackends] =
        {};
    if (upstream_id >= RouteConfig::kMaxUpstreams || backend_idx >= UpstreamTarget::kMaxBackends)
        return nullptr;
    return &in_flight[upstream_id][backend_idx];
}

bool probe_in_flight(u16 upstream_id, u32 backend_idx);

inline void set_probe_in_flight(u16 upstream_id, u32 backend_idx, bool v) {
    bool* s = probe_in_flight_slot(upstream_id, backend_idx);
    if (s != nullptr) *s = v;
}

// Clear ALL per-(upstream, backend) health verdicts. Called from
// sweep_health_probes on a config change (hot reload). The BackendHealth table is
// thread_local and keyed only by NUMERIC (upstream_idx, backend_idx) — it carries
// no config pin and active_down has no timed expiry — so after a reload a verdict
// recorded under the OLD config would wrongly suppress (or pass) a DIFFERENT
// endpoint that now occupies the same numeric slot, and if the new config
// disables health checks there is no future probe to clear it. Reset verdicts,
// streaks, and passive state. O(kMaxUpstreams * kMaxBackends); runs only on reload.
//
// probe_in_flight is deliberately NOT reset. A probe launched under the old config
// may still be in flight via a live Connection that owns its slot's flag; every
// probe now carries a bounded timer (see start_health_probe), so the flag always
// self-clears within upstream_timeout on the probe's teardown. Clearing it here
// would let the next sweep launch a SECOND probe for the same backend while the
// old one is still live, defeating the in-flight overlap guard.
//
// Defined out-of-line in callbacks.cc (not inline here): it is odr-used from
// sweep_health_probes — instantiated in main.cc and the test TUs — and a single
// strong symbol avoids multiple-definition across TUs that include this header.

inline bool backend_initially_ready(const UpstreamTarget& target, u16 uid, u32 index) {
    if (!target.hc_require_initial_success) return true;
    const BackendHealth* h = backend_health(uid, index);
    return h && h->active_initial_success;
}

namespace detail {
using BackendSlot = range_int<0, UpstreamTarget::kMaxBackends>;
using BackendCount = range_int<1, __int128_t{UpstreamTarget::kMaxBackends} + 1>;
using BackendWeightTotal = range_int<0, __int128_t{UpstreamTarget::kMaxBackends} * UINT16_MAX + 1>;
static_assert(UpstreamTarget::kMaxBackends == 8);

template <typename T>
[[nodiscard]] inline decltype(IoEvent::result) checked_io_result(T value) {
    range_int<0, __int128_t{INT32_MAX} + 1> checked;
    if (!checked.try_set(value)) RUT_TRAP("synthetic IoEvent length exceeds INT32_MAX");
    return checked.to<decltype(IoEvent::result)>();
}

[[nodiscard]] constexpr u8 backend_bit(BackendSlot slot) {
    constexpr u8 kBits[] = {1, 2, 4, 8, 16, 32, 64, 128};
    return slot.at(kBits);
}

// A cursor can outlive a change in pool size. Normalize it once, then wrap
// at the current count on each step, including skipped and ejected slots.
struct BackendRotation {
    BackendCount count;
    BackendSlot next;

    [[nodiscard]] bool start(i64 size, u16 cursor) {
        if (!count.try_set(size)) return false;
        return next.try_set(range_int{cursor}.value() % count.value());
    }

    [[nodiscard]] BackendSlot take() {
        const auto slot = next;
        const auto following = slot + range_constant<1>();
        next = following < count.value() ? bounded_remainder<8>(following.to_u64()) : BackendSlot{};
        return slot;
    }
};
}  // namespace detail

// Round-robin over enabled backends, preferring healthy endpoints. If all
// enabled backends are ejected, fail open to the first enabled endpoint in
// rotation. Returning backend_count means no endpoint is enabled.
inline u32 select_backend(u16 upstream_id,
                          u32 backend_count,
                          u64 now_us,
                          const u16* weights,
                          bool strict = false,
                          u8 excluded = 0,
                          const UpstreamTarget* readiness_target = nullptr) {
    static thread_local u16 rr_cursor[RouteConfig::kMaxUpstreams] = {};
    if (backend_count == 0 || backend_count > UpstreamTarget::kMaxBackends ||
        upstream_id >= RouteConfig::kMaxUpstreams)
        return backend_count;
    if (backend_count == 1 && !strict && !readiness_target)
        return weights && weights[0] == 0 ? backend_count : 0;
    auto& cursor = rr_cursor[upstream_id];
    detail::BackendRotation rotation;
    if (!rotation.start(backend_count, cursor)) return backend_count;
    u32 fallback = backend_count;
    u16 fallback_cursor = 0;
    detail::BackendSlot step;
    while (step < backend_count) {
        const auto slot = rotation.take();
        const auto idx = slot.to<decltype(backend_count)>();
        const bool enabled =
            !(weights && weights[slot.index()] == 0) &&
            (excluded & detail::backend_bit(slot)) == 0 &&
            (!readiness_target || backend_initially_ready(*readiness_target, upstream_id, idx));
        if (enabled) {
            if (fallback == backend_count) {
                fallback = idx;
                fallback_cursor = rotation.next.to<u16>();
            }
            if (!backend_ejected(upstream_id, idx, now_us)) {
                cursor = rotation.next.to<u16>();
                return idx;
            }
        }
        if (!step.try_set((step + range_constant<1>()).value())) break;
    }
    if (strict) return backend_count;
    if (fallback != backend_count) cursor = fallback_cursor;
    return fallback;
}

inline u32 select_backend(u16 upstream_id, u32 backend_count, u64 now_us) {
    if (upstream_id >= RouteConfig::kMaxUpstreams) return 0;
    return select_backend(upstream_id, backend_count, now_us, nullptr);
}

// Capacity is computed over configured enabled weights, independently of request retries.
inline bool upstream_capacity_available(const UpstreamTarget& target, u16 uid, u64 now) {
    if (target.minimum_healthy_weight_percent == 0) return true;
    range_int<1, 101> threshold;
    if (!threshold.try_set(target.minimum_healthy_weight_percent) ||
        target.addr_count > UpstreamTarget::kMaxBackends)
        return false;
    detail::BackendWeightTotal configured, healthy;
    detail::BackendSlot i;
    while (i < target.addr_count) {
        const auto index = i.index();
        const auto weight = range_int{target.weights[index]};
        if (!configured.try_set((configured + weight).value())) return false;
        if (backend_initially_ready(target, uid, i.to<decltype(target.addr_count)>()) &&
            !backend_ejected(uid, i.to<decltype(target.addr_count)>(), now) &&
            !healthy.try_set((healthy + weight).value()))
            return false;
        if (!i.try_set((i + range_constant<1>()).value())) break;
    }
    return configured != 0 && healthy.scaled_by<100>().value() >= (configured * threshold).value();
}

// Choose the regular tier while any enabled, ready and healthy regular target
// exists; otherwise choose the corresponding backup tier.
inline u8 failover_eligible(const UpstreamTarget& target, u16 uid, u64 now) {
    detail::BackendCount count;
    constexpr u8 kValidMasks[] = {0, 1, 3, 7, 15, 31, 63, 127, 255};
    if (target.failover_mask == 0 || !count.try_set(target.addr_count)) return 0;
    const u64 kFailoverMask = target.failover_mask;
    const u64 kValidMask = count.at(kValidMasks);
    if ((kFailoverMask & ~kValidMask) != 0 || !upstream_capacity_available(target, uid, now))
        return 0;
    u8 regular = 0, backup = 0;
    detail::BackendSlot i;
    while (i < target.addr_count) {
        const auto index = i.index();
        if (target.weights[index] != 0 &&
            backend_initially_ready(target, uid, i.to<decltype(target.addr_count)>()) &&
            !backend_ejected(uid, i.to<decltype(target.addr_count)>(), now)) {
            const auto bit = detail::backend_bit(i);
            if (target.failover_mask & bit)
                backup |= bit;
            else
                regular |= bit;
        }
        if (!i.try_set((i + range_constant<1>()).value())) break;
    }
    return regular != 0 ? regular : backup;
}

inline u32 select_strict_backend(const UpstreamTarget& target, u16 uid, u64 now, u8 excluded) {
    if (!upstream_capacity_available(target, uid, now)) return target.addr_count;
    return select_backend(uid, target.addr_count, now, target.weights, true, excluded, &target);
}

// Selection uses only the owning shard's sidecar in the pinned configuration.
// Ties rotate at this forward site. Health eligibility matches existing fail-open
// behavior: if every unattempted endpoint is ejected, consider that remaining set.
inline u32 select_forward_backend(const RouteConfig* cfg,
                                  u32 shard,
                                  ForwardLoadBalance spec,
                                  u16 uid,
                                  u32 count,
                                  u64 now,
                                  u8 excluded_backends) {
    if (!cfg || shard >= kMaxShards || uid >= cfg->upstream_count || count == 0 ||
        count > UpstreamTarget::kMaxBackends || count != cfg->upstreams[uid].addr_count)
        return count;
    if (!forward_load_balance_valid(spec)) return count;
    const auto& target = cfg->upstreams[uid];
    const bool strict = target.minimum_healthy_weight_percent != 0 || target.failover_mask != 0;
    if (target.failover_mask != 0) {
        if (spec.policy == LoadBalancePolicy::ConsistentHash) return count;
        excluded_backends |= (~ModularBits{failover_eligible(target, uid, now)}).bits();
    }
    // Native callers without a compiled forward site retain their legacy path.
    if (spec.policy == LoadBalancePolicy::None) {
        for (u32 i = 0; i < count; ++i)
            if (cfg->upstreams[uid].weights[i] != 1) return count;
        if (strict) return select_strict_backend(target, uid, now, excluded_backends);
        if (!target.hc_require_initial_success)
            return excluded_backends == 0
                       ? select_backend(uid, count, now)
                       : select_backend(uid, count, now, nullptr, false, excluded_backends);
        return select_backend(uid, count, now, target.weights, false, excluded_backends, &target);
    }
    if (strict && !upstream_capacity_available(target, uid, now)) return count;
    auto& state = cfg->backend_selection[shard];
    const i64 site_index = range_int{spec.site}.value() - 1;
    auto& cursor = state.cursor[site_index];
    const auto& weights = cfg->upstreams[uid].weights;
    detail::BackendRotation rotation;
    if (!rotation.start(count, cursor)) return count;
    const auto pool_size = rotation.count;
    u8 ready = 0, healthy = 0;
    for (detail::BackendSlot step; step.value() < pool_size.value();) {
        const auto slot = rotation.take();
        const auto i = slot.to<decltype(count)>();
        const auto bit = detail::backend_bit(slot);
        if (weights[slot.index()] != 0 && (excluded_backends & bit) == 0 &&
            backend_initially_ready(target, uid, i)) {
            ready |= bit;
            if (!backend_ejected(uid, i, now)) healthy |= bit;
        }
        if (!step.try_set((step + range_constant<1>()).value())) break;
    }
    const u8 candidates = strict || healthy != 0 ? healthy : ready;
    u8 eligible = 0;
    u32 best = count;
    for (detail::BackendSlot step; step.value() < pool_size.value();) {
        const auto slot = rotation.take();
        const auto bit = detail::backend_bit(slot);
        if ((candidates & bit) != 0) {
            const auto i = slot.to<decltype(count)>();
            bool keep = true;
            // Compare exact active/weight ratios without division or narrowing.
            if (spec.policy == LoadBalancePolicy::LeastRequests && best != count) {
                const auto lhs = range_int{state.active[uid][i]} * range_int{weights[best]};
                const auto rhs = range_int{state.active[uid][best]} * range_int{weights[i]};
                if (lhs.value() > rhs.value())
                    keep = false;
                else if (lhs.value() < rhs.value())
                    eligible = 0;
            }
            if (keep) {
                eligible |= bit;
                best = i;
            }
        }
        if (!step.try_set((step + range_constant<1>()).value())) break;
    }
    if (eligible == 0) return count;  // No fallback can reactivate weight zero.
    if (spec.policy == LoadBalancePolicy::ConsistentHash) {
        range_int<0, __int128_t{UpstreamTarget::kMaxBackends} + 1> chosen;
        if (!chosen.try_set(select_consistent_hash(spec, target.addrs, weights, count, eligible)))
            return count;
        return chosen.to<decltype(count)>();
    }
    auto& previous = state.weighted_eligible[site_index];
    auto& current = state.weighted_current[site_index];
    if (previous != eligible) {
        for (u32 i = 0; i < count; ++i) current[i] = 0;
        previous = eligible;
    }
    detail::BackendWeightTotal total;
    best = count;
    u16 next_cursor = 0;
    for (detail::BackendSlot step; step.value() < pool_size.value();) {
        const auto slot = rotation.take();
        if ((eligible & detail::backend_bit(slot)) != 0) {
            const auto i = slot.to<decltype(count)>();
            const auto weight = range_int{weights[i]};
            if (!(range_int{current[i]} + weight).to(&current[i]) ||
                !total.try_set((total + weight).value()))
                return count;
            if (best == count || current[i] > current[best]) {
                best = i;
                next_cursor = rotation.next.to<u16>();
            }
        }
        if (!step.try_set((step + range_constant<1>()).value())) break;
    }
    if (best == count || !(range_int{current[best]} - total).to(&current[best])) return count;
    cursor = next_cursor;
    return best;
}
inline void hold_backend_active(Connection& conn, const RouteConfig* cfg = nullptr) {
    conn.release_backend_active();
    if (!cfg) cfg = conn.request_config.config_ptr();
    if (!cfg || conn.shard_id >= kMaxShards || conn.upstream_idx >= RouteConfig::kMaxUpstreams ||
        conn.upstream_backend_idx >= UpstreamTarget::kMaxBackends)
        return;
    conn.backend_active =
        &cfg->backend_selection[conn.shard_id].active[conn.upstream_idx][conn.upstream_backend_idx];
    // Do not acquire a release obligation if the counter cannot advance.
    if (!try_add_to(conn.backend_active, 1)) conn.backend_active = nullptr;
}

// --- Active HTTP health-check probes ---
//
// A probe is a Connection with fd == -1 (no downstream client) whose upstream_fd
// is a fresh socket to ONE backend of an hc_enabled upstream. The 1s sweep
// (EventLoopCRTP::sweep_health_probes) calls start_health_probe per backend; the
// probe connects, sends `GET <hc_path> HTTP/1.1`, parses the response status, and
// feeds the result into the SAME per-shard BackendHealth used by passive
// ejection (record_backend_result), so select_backend honors both signals — no
// parallel health state. Teardown goes through free_probe_conn; io_uring uses
// its close ledger with client metrics disabled, while reactors reclaim directly.
//
// Format "<ipv4>:<port>" (network-order sockaddr_in) for the probe Host header.
inline constexpr i64 kProbeHostBytes = sizeof("255.255.255.255:65535") - 1;
using ProbeHostLength = range_int<0, kProbeHostBytes + 1>;

[[nodiscard]] inline ProbeHostLength format_probe_host(char (&out)[kProbeHostBytes],
                                                       const struct sockaddr_in& addr) {
    ProbeHostLength written;
    auto append = [&](i64 number, char separator) {
        char scratch[kFormatIntegerBufferSize];
        const Str digits = format_integer(number, scratch);
        range_int<1, 6> length;
        if (!length.try_set(digits.len.value())) return false;
        const auto end = written + length;
        range_int<0, kProbeHostBytes> start;
        range_int<0, kProbeHostBytes> separator_slot;
        if (!start.try_set(written.value()) ||
            (separator && !separator_slot.try_set(end.value())) ||
            !written.try_set(separator ? (end + range_constant<1>()).value() : end.value()))
            return false;
        __builtin_memcpy(out + start.index(), digits.ptr, length.to_u64());
        if (separator) separator_slot.at(out) = separator;
        return true;
    };
    const auto* bytes = reinterpret_cast<const u8*>(&addr.sin_addr.s_addr);
    for (range_int<0, 4> i;;) {
        if (!append(bytes[i.index()], i == 3 ? ':' : '.')) return {};
        if (!i.try_set((i + range_constant<1>()).value())) break;
    }
    if (!append(ntohs(addr.sin_port), 0)) return {};
    return written;
}

// Build `GET <hc_path> HTTP/1.1\r\nHost: <ip:port>\r\nConnection: close\r\n
// User-Agent: rut-healthcheck\r\n\r\n` into the connection-owned recv_buf (a
// probe never receives client bytes, so recv_buf is free for the request).
inline bool build_probe_request(Connection& conn, const UpstreamTarget& target, u32 backend_idx) {
    auto& buf = conn.recv_buf;
    static constexpr char kGet[] = "GET ";
    static constexpr char kProto[] = " HTTP/1.1\r\nHost: ";
    static constexpr char kTail[] = "\r\nConnection: close\r\nUser-Agent: rut-healthcheck\r\n";
    static constexpr char kColon[] = ": ";
    static constexpr char kCrLf[] = "\r\n";
    char host[kProbeHostBytes];
    constexpr auto kSeparators =
        range_constant<sizeof(kColon) - 1>() + range_constant<sizeof(kCrLf) - 1>();
    constexpr auto kFixed =
        range_constant<sizeof(kGet) - 1>() + range_constant<sizeof(kProto) - 1>() +
        range_constant<sizeof(kTail) - 1>() + range_constant<sizeof(kCrLf) - 1>();
    constexpr auto kMaxHeader = range_constant<ActiveHealthHeaders::kMaxName>() +
                                range_constant<ActiveHealthHeaders::kMaxValue>() + kSeparators;
    constexpr auto kMaxRequest = kFixed + range_constant<sizeof(target.hc_path)>() +
                                 range_constant<sizeof(target.hc_host)>() +
                                 kMaxHeader.scaled_by<ActiveHealthHeaders::kMaxCount>();
    static_assert(kMaxRequest.value() <= range_constant<SlicePool::kSliceSize>().value());
    static_assert(sizeof(host) <= sizeof(target.hc_host));

    // Preflight the exact request before committing any bytes to the slice.
    range_int<1, sizeof(target.hc_path) + 1> path_bytes;
    range_int<1, sizeof(target.hc_host) + 1> host_bytes;
    if (!path_bytes.try_set(target.hc_path_len ? target.hc_path_len : 1) ||
        target.hc_headers.count > ActiveHealthHeaders::kMaxCount)
        return false;
    const char* hostname = target.hc_host;
    if (target.hc_host_len) {
        if (!host_bytes.try_set(target.hc_host_len)) return false;
    } else {
        if (backend_idx >= target.addr_count || backend_idx >= UpstreamTarget::kMaxBackends ||
            !host_bytes.try_set(format_probe_host(host, target.addrs[backend_idx]).value()))
            return false;
        hostname = host;
    }
    const auto header_count = range_int{target.hc_headers.count};
    range_int<0, kMaxRequest.value() + 1> required = kFixed + path_bytes + host_bytes;
    for (range_int<0, ActiveHealthHeaders::kMaxCount> i; i.value() < header_count.value();) {
        const auto& entry = i.at(target.hc_headers.entries);
        range_int<0, __int128_t{ActiveHealthHeaders::kMaxName} + 1> name;
        range_int<0, __int128_t{ActiveHealthHeaders::kMaxValue} + 1> value;
        if (!name.try_set(entry.name_len) || !value.try_set(entry.value_len) ||
            !required.try_set((required + name + value + kSeparators).value()))
            return false;
        if (!i.try_set((i + range_constant<1>()).value())) break;
    }
    if (required > buf.write_avail()) return false;
    buf.append_up_to_capacity(reinterpret_cast<const u8*>(kGet), sizeof(kGet) - 1);
    if (target.hc_path_len > 0)
        buf.append_up_to_capacity(reinterpret_cast<const u8*>(target.hc_path), target.hc_path_len);
    else
        buf.append_up_to_capacity(reinterpret_cast<const u8*>("/"), 1);
    buf.append_up_to_capacity(reinterpret_cast<const u8*>(kProto), sizeof(kProto) - 1);
    buf.append_up_to_capacity(reinterpret_cast<const u8*>(hostname), host_bytes.value());
    buf.append_up_to_capacity(reinterpret_cast<const u8*>(kTail), sizeof(kTail) - 1);
    for (range_int<0, ActiveHealthHeaders::kMaxCount> i; i.value() < header_count.value();) {
        const auto& entry = i.at(target.hc_headers.entries);
        buf.append_up_to_capacity(reinterpret_cast<const u8*>(entry.name), entry.name_len);
        buf.append_up_to_capacity(reinterpret_cast<const u8*>(kColon), sizeof(kColon) - 1);
        buf.append_up_to_capacity(reinterpret_cast<const u8*>(entry.value), entry.value_len);
        buf.append_up_to_capacity(reinterpret_cast<const u8*>(kCrLf), sizeof(kCrLf) - 1);
        if (!i.try_set((i + range_constant<1>()).value())) break;
    }
    buf.append_up_to_capacity(reinterpret_cast<const u8*>(kCrLf), sizeof(kCrLf) - 1);
    return true;
}

template <typename Loop>
void free_probe_conn(Loop* loop, Connection& conn) {
    // Minimal teardown — close the probe socket (EPOLL_CTL_DEL first) and return
    // the slot. Never touches metrics/epoch/access-log/keepalive (the probe is
    // not a real request). Reactor backends reclaim immediately; io_uring keeps
    // the buffers and in-flight guard until exact target/cancel ownership drains.
    loop->free_health_probe(conn);
}

// Resolve a probe's configuration only while its launching snapshot is current.
// The same numeric upstream and backend indices can refer to a different
// target after reload.
template <typename Loop>
inline const UpstreamTarget* current_probe_target(Loop* loop, const Connection& conn) {
    const RouteConfig* cur = pinned_config_ptr(loop->config_ptr);
    if (cur == nullptr || cur != conn.request_config.config_ptr() ||
        cur->http_cache_identity != conn.health_probe_config_identity ||
        conn.upstream_idx >= cur->upstream_count)
        return nullptr;
    const UpstreamTarget& target = cur->upstreams[conn.upstream_idx];
    return conn.upstream_backend_idx < target.addr_count ? &target : nullptr;
}

template <typename Loop>
inline void record_probe_if_current(Loop* loop,
                                    Connection& conn,
                                    ActiveProbeOutcome outcome,
                                    u64 now_us) {
    if (const auto* target = current_probe_target(loop, conn)) {
        record_active_probe_result(
            conn.upstream_idx, conn.upstream_backend_idx, outcome, now_us, target->hc_thresholds);
        if constexpr (requires { loop->health_probe_issued[0][0]; }) {
            if (target->hc_interval_ms == 0 &&
                !probe_backend_latched_down(conn.upstream_idx, conn.upstream_backend_idx))
                loop->health_probe_issued[conn.upstream_idx][conn.upstream_backend_idx] = false;
        }
    }
}

template <typename Loop>
void on_probe_response(void* lp, Connection& conn, IoEvent ev);
template <typename Loop>
void on_probe_sent(void* lp, Connection& conn, IoEvent ev);
template <typename Loop>
void on_probe_connected(void* lp, Connection& conn, IoEvent ev);

// Returns true iff a probe connect was submitted. Returns false for a skipped
// probe or a local setup failure. sweep_health_probes budgets successful issues
// against the reactor pending ring or io_uring SQ headroom.
template <typename Loop>
bool start_health_probe(Loop* loop, u16 upstream_idx, u32 backend_idx) {
    const RouteConfig* config = pinned_config_ptr(loop->config_ptr);
    if (config == nullptr || upstream_idx >= config->upstream_count) return false;
    const UpstreamTarget& target = config->upstreams[upstream_idx];
    if (backend_idx >= target.addr_count || target.weights[backend_idx] == 0 ||
        !target.hc_enabled || target.hc_path_len >= sizeof(target.hc_path) ||
        target.hc_host_len >= sizeof(target.hc_host) ||
        target.hc_https_sni_len >= sizeof(target.hc_https_sni) ||
        (target.hc_https_sni_len &&
         (!target.tls.enabled || target.http2 || target.hc_type != ActiveHealthType::Http ||
          target.hc_https_sni[target.hc_https_sni_len] != 0 ||
          !valid_probe_tls_name({target.hc_https_sni, target.hc_https_sni_len}))) ||
        !target.hc_headers.valid() ||
        (target.hc_headers.count && target.hc_type == ActiveHealthType::Tcp) ||
        (target.hc_host_len && (!active_health_host_valid({target.hc_host, target.hc_host_len}) ||
                                target.hc_type == ActiveHealthType::Tcp)) ||
        !valid_active_health_check(target.hc_type,
                                   target.hc_path,
                                   target.hc_path_len,
                                   target.hc_interval_ms,
                                   target.hc_expected_status,
                                   target.hc_thresholds,
                                   target.hc_timeout_ms,
                                   target.hc_healthy_statuses,
                                   target.hc_unhealthy_interval_ms,
                                   target.passive_health.enabled,
                                   target.hc_require_initial_success,
                                   target.hc_unhealthy_statuses) ||
        (target.http2 && target.hc_type != ActiveHealthType::Tcp))
        return false;

    // Reserve a margin of Connection slots for real client traffic. Near
    // kMaxConns a due sweep can launch up to kMaxProbesPerSweep (32) probes,
    // and a stalled health endpoint pins each probe slot until upstream_timeout
    // (~30s). Without a floor those probes could consume the last free slots
    // and real accepts would be refused for that whole window. Refuse to
    // allocate a probe when it would consume the reserve; the deferred
    // probe simply retries on the next sweep (probe_in_flight is left unset, so
    // the retry is idempotent). The reserve (64) comfortably exceeds a full
    // 32-probe sweep burst yet is negligible against kMaxConns (16384), so it
    // never meaningfully reduces real-traffic capacity. Checked before
    // set_probe_in_flight so a deferral leaves no guard to clear.
    // An HTTPS probe also needs a child TLS transport slot.
    const u32 kSlotFloor = target.tls.enabled && target.hc_type != ActiveHealthType::Tcp ? 65 : 64;
    if (loop->free_conn_slots() <= kSlotFloor) return false;

    // At most one outstanding probe per backend (see probe_in_flight). A backend
    // that accepts but never responds otherwise accumulates a probe Connection per
    // due sweep until each times out. Mark BEFORE alloc_conn and clear on EVERY
    // exit-after-mark path below (alloc/create-socket failure here, every other
    // path through free_probe_conn).
    if (probe_in_flight(upstream_idx, backend_idx)) return false;
    set_probe_in_flight(upstream_idx, backend_idx, true);

    Connection* cptr = loop->alloc_conn();
    if (cptr == nullptr) {  // slot exhaustion: never starve real traffic
        set_probe_in_flight(upstream_idx, backend_idx, false);
        return false;
    }
    Connection& conn = *cptr;
    conn.is_health_probe = true;
    conn.health_probe_tcp = target.hc_type == ActiveHealthType::Tcp;
    conn.set_metrics_client(false);
    conn.fd = -1;
    conn.upstream_idx = upstream_idx;
    detail::BackendSlot backend_slot;
    if (!backend_slot.try_set(backend_idx)) return false;
    conn.upstream_backend_idx = backend_slot.to<u8>();
    // Capture identity without retaining pointers into configuration storage.
    // A replacement at the same address must not accept this probe's verdict.
    conn.request_config.set_borrowed(config);
    conn.health_probe_config_identity = config->http_cache_identity;

    // Probe-SETUP failures below (create_socket / alloc_buf / submit_connect) are
    // LOCAL resource or kernel-submission failures, not backend health signals —
    // they must NOT mark the backend down (else local fd/slice pressure would
    // eject healthy backends, and active_down is success-gated so it would stay
    // ejected). Just free and skip this probe; the next sweep retries. Only
    // genuine on-wire outcomes (connect refused/reset, send/recv result, response)
    // feed record_active_probe_result.
    const i32 kProbeFd = UpstreamPool::create_socket();
    if (kProbeFd < 0) {
        // The one mark-then-exit path that bypasses free_probe_conn, so clear the
        // in-flight guard inline.
        set_probe_in_flight(upstream_idx, backend_idx, false);
        loop->free_conn(conn);
        return false;
    }
    conn.upstream_fd = kProbeFd;
    // The response lands in upstream_recv_buf (recv_buf holds the request).
    if (!conn.health_probe_tcp && !loop->alloc_upstream_buf(conn)) {
        free_probe_conn(loop, conn);
        return false;
    }

    conn.reset_request_receive_buffer();
    if (!conn.health_probe_tcp && !build_probe_request(conn, target, backend_idx)) {
        free_probe_conn(loop, conn);
        return false;
    }

    // io_uring reads the connect address after submission. Keep it in an owned,
    // otherwise unused send slice instead of borrowing a reloadable config.
    conn.send_buf.reset();
    conn.send_buf.append_up_to_capacity(reinterpret_cast<const u8*>(&target.addrs[backend_idx]),
                                        sizeof(target.addrs[backend_idx]));

    conn.set_slots(nullptr, nullptr, nullptr, &on_probe_connected<Loop>);
    if (!loop->submit_connect(conn, conn.send_buf.data(), sizeof(target.addrs[backend_idx]))) {
        free_probe_conn(loop, conn);
        return false;
    }
    // Bound the probe's lifetime. A probe Connection is not a client accept, so
    // nothing else puts it on the keepalive wheel; a backend that completes the
    // connect but never responds (or a connect that stays pending) would otherwise
    // keep this Connection alive forever with upstream I/O armed and
    // probe_in_flight set — permanently suppressing all future probes for the
    // backend and leaking the slot. Arm one 1s-wheel deadline for the entire
    // probe, using the configured timeout or inheriting upstream_timeout (30s
    // by default). The Timeout tick reaps a stalled probe as a
    // health FAILURE and frees it (clearing probe_in_flight so the next sweep
    // re-probes). Every fast completion path frees via free_probe_conn ->
    // free_health_probe -> free_conn, which removes the wheel entry, so a completed
    // probe can never leave a stale entry to fire later against a reused slot.
    const u32 kTimeoutSeconds =
        target.hc_timeout_ms ? target.hc_timeout_ms / 1000 : loop->upstream_timeout;
    loop->timer.add(&conn, kTimeoutSeconds);
    return true;
}

template <typename Loop>
void on_probe_connected(void* lp, Connection& conn, IoEvent ev) {
    auto* loop = static_cast<Loop*>(lp);
    if (ev.aux == kLocalSubmitFailureAux) {
        free_probe_conn(loop, conn);
        return;
    }
    if (ev.result < 0) {
        record_probe_if_current(
            loop,
            conn,
            ev.result == -ETIMEDOUT ? ActiveProbeOutcome::Timeout : ActiveProbeOutcome::Transport,
            monotonic_us());
        free_probe_conn(loop, conn);
        return;
    }
    if (conn.health_probe_tcp) {
        record_probe_if_current(loop, conn, ActiveProbeOutcome::Healthy, monotonic_us());
        free_probe_conn(loop, conn);
        return;
    }
    conn.set_slots(nullptr, nullptr, nullptr, &on_probe_sent<Loop>);
    // submit failure is local (kernel submission), not a backend signal — skip.
    if (!loop->submit_send_upstream(conn, conn.recv_buf.data(), conn.recv_buf.len())) {
        free_probe_conn(loop, conn);
    }
}

template <typename Loop>
void on_probe_sent(void* lp, Connection& conn, IoEvent ev) {
    auto* loop = static_cast<Loop*>(lp);
    // A local epoll submission failure is not evidence that the backend is
    // unhealthy.  The queued completion still owns normal probe teardown, but
    // must not enter the health failure accounting below.
    if (ev.aux == kLocalSubmitFailureAux) {
        free_probe_conn(loop, conn);
        return;
    }
    const auto* target = current_probe_target(loop, conn);
    if (ev.result < 0 || (ev.result == 0 && target && target->hc_thresholds.classified())) {
        record_probe_if_current(
            loop,
            conn,
            ev.result == -ETIMEDOUT ? ActiveProbeOutcome::Timeout : ActiveProbeOutcome::Transport,
            monotonic_us());
        free_probe_conn(loop, conn);
        return;
    }
    conn.set_slots(nullptr, nullptr, &on_probe_response<Loop>, nullptr);
    if (conn.upstream_recv_buf.len() > 0) {
        IoEvent synth = {conn.id,
                         detail::checked_io_result(conn.upstream_recv_buf.len()),
                         0,
                         0,
                         IoEventType::UpstreamRecv,
                         0,
                         0,
                         conn.upstream_episode};
        on_probe_response<Loop>(lp, conn, synth);
        return;
    }
    // submit failure is local (kernel submission), not a backend signal — skip.
    if (!loop->submit_recv_upstream(conn)) {
        free_probe_conn(loop, conn);
    }
}

template <typename Loop>
void on_probe_response(void* lp, Connection& conn, IoEvent ev) {
    auto* loop = static_cast<Loop*>(lp);
    const u64 kNowUs = monotonic_us();
    if (ev.aux == kLocalSubmitFailureAux) {
        free_probe_conn(loop, conn);
        return;
    }
    if (ev.result <= 0 && conn.upstream_recv_buf.len() == 0) {
        record_probe_if_current(
            loop,
            conn,
            ev.result == -ETIMEDOUT ? ActiveProbeOutcome::Timeout : ActiveProbeOutcome::Transport,
            kNowUs);
        free_probe_conn(loop, conn);
        return;
    }
    HttpResponseParser parser;
    ParsedResponse resp;
    ParseStatus status;
    for (;;) {
        resp.reset();
        parser.reset();
        status = parser.parse(conn.upstream_recv_buf.data(), conn.upstream_recv_buf.len(), &resp);
        const auto* target = current_probe_target(loop, conn);
        if (!target ||
            (target->hc_unhealthy_statuses.empty() && !target->hc_thresholds.classified()) ||
            status != ParseStatus::Complete || resp.status_code >= 200 || resp.status_code == 101)
            break;
        conn.upstream_recv_buf.consume(parser.header_end);
        if (conn.upstream_recv_buf.len() == 0) {
            if (ev.result <= 0) break;
            if (!loop->submit_recv_upstream(conn)) free_probe_conn(loop, conn);
            return;
        }
    }
    // Headers split across packets: keep reading while bytes arrive and buffer space
    // remains. The probe's upstream_timeout bounds stalled/trickling responses.
    if (status == ParseStatus::Incomplete && ev.result > 0 &&
        conn.upstream_recv_buf.write_avail() > 0) {
        if (!loop->submit_recv_upstream(conn)) {
            free_probe_conn(loop, conn);
        }
        return;
    }
    // Pin to the launching config: a hot reload mid-probe can repoint the numeric
    // upstream_idx at a different upstream. Guard BEFORE the expected-status
    // comparison — after a swap the response is meaningless, so free without
    // recording (the stale result must not touch the new backend at this index).
    if (const auto* target = current_probe_target(loop, conn)) {
        const bool kHealthy = status == ParseStatus::Complete &&
                              (!target->hc_thresholds.classified() || resp.status_code >= 200) &&
                              (target->hc_healthy_statuses.empty()
                                   ? resp.status_code == target->hc_expected_status
                                   : target->hc_healthy_statuses.contains(resp.status_code));
        if (status != ParseStatus::Complete || kHealthy || target->hc_unhealthy_statuses.empty() ||
            resp.status_code < 200 || target->hc_unhealthy_statuses.contains(resp.status_code))
            record_probe_if_current(loop,
                                    conn,
                                    kHealthy                  ? ActiveProbeOutcome::Healthy
                                    : ev.result == -ETIMEDOUT ? ActiveProbeOutcome::Timeout
                                    : status != ParseStatus::Complete || resp.status_code < 200
                                        ? ActiveProbeOutcome::Transport
                                        : ActiveProbeOutcome::Http,
                                    kNowUs);
    }
    free_probe_conn(loop, conn);
}

// CONNECT and OPTIONS are the longest methods recognized by the fallback.
using LogMethodLength = range_int<0, 8>;
[[nodiscard]] u8 parse_log_method_fallback(const u8* data, i64 len, LogMethodLength* method_len);
void capture_request_metadata(Connection& conn);

template <typename Loop>
bool handle_configured_unmatched_response(Loop* loop, Connection& conn, const RouteConfig* config);
template <typename Loop>
bool handle_configured_strict_local_response(Loop* loop,
                                             Connection& conn,
                                             const RouteConfig* config,
                                             u16 policy_id);
template <typename Loop>
bool handle_configured_strict_local_response_in_scope(
    Loop* loop,
    Connection& conn,
    const RouteConfig* config,
    u16 policy_id,
    const RouteConfig::StrictLocalResponseView& view);
[[nodiscard]] i64 pipeline_leftover(const Connection& conn);
PipelineTransitionResult pipeline_transition_status(const Connection& conn);
PipelineTransitionResult pipeline_advance(Connection& conn);
PipelineTransitionResult pipeline_shift(Connection& conn);

using Http1BufferExtent = range_int<0, UINT32_MAX + 1LL>;

// Count raw chunk framing as well as data, stopping before any successor.
// Local reuse needs Done at the exact end. A streaming upload can also
// forward a partial span and resume the same parser on the next receive.
[[nodiscard]] inline ChunkStatus scan_request_chunks(ChunkedParser& parser,
                                                     const u8* data,
                                                     Http1BufferExtent length,
                                                     Http1BufferExtent* consumed) {
    Http1BufferExtent offset;
    ChunkStatus status = ChunkStatus::NeedMore;
    range_int<0, UINT32_MAX> start;
    const auto last = length - range_constant<1>();
    while (start.try_set_at_most(offset, last)) {
        i64 bytes = 0, out_start = 0, out_len = 0;
        status = parser.feed(
            data + start.index(), (length - offset).value(), &bytes, &out_start, &out_len);
        Http1BufferExtent step;
        if (status == ChunkStatus::Error || !step.try_set(bytes) ||
            !offset.try_set_at_most(offset + step, length))
            return ChunkStatus::Error;
        if (status != ChunkStatus::Data) break;
        if (step == 0) return ChunkStatus::Error;
    }
    *consumed = offset;
    return status;
}

// Prove that recv_buf contains one complete, strictly parsed HTTP/1 request at
// [0, req_initial_send_len), optionally followed by successor bytes.  This is
// intentionally conservative: ambiguous Transfer-Encoding shapes are terminal
// for ordinary local responses as well as proxy admission.
inline bool ordinary_local_response_request_boundary_reusable(const Connection& conn) {
    if (conn.protocol != ConnProtocol::Http11 || !conn.req_strict_h1_complete ||
        conn.req_malformed || conn.recv_buf.data() == nullptr || conn.req_header_end == 0 ||
        range_int{conn.req_header_end}.value() > conn.req_initial_send_len ||
        conn.req_initial_send_len > range_int{conn.recv_buf.len()}.value())
        return false;

    const bool is_h10 = conn.req_http_version == std::to_underlying(HttpVersion::Http10);
    const bool is_h11 = conn.req_http_version == std::to_underlying(HttpVersion::Http11);
    if (!is_h10 && !is_h11) return false;

    const auto te = conn.req_client_transfer_encoding;
    const bool has_te = conn.req_client_has_transfer_encoding;
    if ((te == RequestTransferEncoding::None && has_te) ||
        (te != RequestTransferEncoding::None && !has_te) ||
        te == RequestTransferEncoding::Unparsed || te == RequestTransferEncoding::Unsupported)
        return false;
    if (conn.req_client_has_content_length && has_te) return false;

    Http1BufferExtent initial_send;
    if (!initial_send.try_set(conn.req_initial_send_len)) return false;
    const auto body_len = initial_send - range_int{conn.req_header_end};
    if (te == RequestTransferEncoding::FinalChunked) {
        if (is_h10 || !has_te || conn.req_client_has_content_length ||
            conn.req_body_mode != BodyMode::Chunked || conn.req_content_length != 0 ||
            conn.req_body_remaining != 0 ||
            conn.req_chunk_parser.state != ChunkedParser::State::Complete)
            return false;

        // req_initial_send_len is an ownership boundary, not merely cached
        // metadata.  Re-parse exactly its alleged body span so neither a
        // truncated terminal chunk nor successor bytes hidden beyond the real
        // terminal chunk can make a local response reusable.
        range_int<0, UINT32_MAX> body_start;
        if (body_len <= 0 || !body_start.try_set(conn.req_header_end)) return false;
        const u8* body = conn.recv_buf.data() + body_start.index();
        const auto length = body_len.max(range_constant<1>());
        Http1BufferExtent offset;
        ChunkedParser probe;
        probe.reset();
        return scan_request_chunks(probe, body, length, &offset) == ChunkStatus::Done &&
               probe.state == ChunkedParser::State::Complete && offset == length.value();
    }

    if (te != RequestTransferEncoding::None || has_te) return false;
    if (!conn.req_client_has_content_length) {
        return conn.req_body_mode == BodyMode::None && conn.req_content_length == 0 &&
               conn.req_body_remaining == 0 &&
               conn.req_initial_send_len == range_int{conn.req_header_end}.value();
    }
    if (conn.req_content_length == 0) {
        return conn.req_body_mode == BodyMode::None && conn.req_body_remaining == 0 &&
               conn.req_initial_send_len == range_int{conn.req_header_end}.value();
    }
    return conn.req_body_mode == BodyMode::ContentLength && conn.req_body_remaining == 0 &&
           conn.req_content_length == body_len.value();
}

// During the initial upstream connect, recv_buf can gain the remainder of the
// current request after the first partial upload snapshot was captured. Refresh
// only that exact request boundary before admitting a lossy successor; never
// reparse a retry snapshot or promote bytes past a complete body.
inline bool refresh_initial_connect_request_boundary(Connection& conn) {
    if (conn.retry_req_send_len != 0 || conn.recv_buf.data() == nullptr ||
        conn.req_header_end == 0 || conn.req_header_end > conn.recv_buf.len() ||
        !conn.req_strict_h1_complete || conn.req_malformed)
        return false;
    HttpParser parser;
    ParsedRequest request;
    parser.reset();
    request.reset();
    if (parser.parse(conn.recv_buf.data(), conn.recv_buf.len(), &request) !=
            ParseStatus::Complete ||
        parser.header_end != conn.req_header_end ||
        (request.version != HttpVersion::Http10 && request.version != HttpVersion::Http11) ||
        std::to_underlying(request.version) != conn.req_http_version || request.upgrade ||
        request.has_upgrade_header || request.target_has_fragment ||
        request.method == HttpMethod::Unknown || map_log_method(request.method) != conn.req_method)
        return false;
    using BufferOffset = range_int<0, __int128_t{UINT32_MAX} + 1>;
    const auto kHeaderEnd = range_int{parser.header_end};
    const auto kBufferedSize = range_int{conn.recv_buf.len()};
    BufferOffset body_len;
    if (!body_len.try_set((kBufferedSize - kHeaderEnd).value())) return false;
    if (request.has_content_length) {
        if (!request_content_length_identity_is_valid(request) ||
            request.content_length != conn.req_content_length || request.chunked ||
            request.content_length > body_len.value())
            return false;
        range_int<0, __int128_t{UINT32_MAX} + 1> buffered_body;
        if (!buffered_body.try_set(request.content_length)) return false;
        const i64 initial_send_len = (range_int{parser.header_end} + buffered_body).value();
        if (initial_send_len > range_int{conn.recv_buf.len()}.value()) return false;
        conn.req_body_mode = request.content_length == 0 ? BodyMode::None : BodyMode::ContentLength;
        conn.req_body_remaining = 0;
        conn.req_initial_send_len = initial_send_len;
        conn.downstream_req_size = conn.req_initial_send_len;
        conn.req_size = conn.req_initial_send_len;
        conn.request_body_fully_buffered = true;
        return true;
    }
    if (request.chunked) {
        ChunkedParser probe;
        probe.reset();
        BufferOffset pos;
        while (pos.value() < body_len.value() && probe.state != ChunkedParser::State::Complete) {
            i64 consumed = 0, out_start = 0, out_len = 0;
            BufferOffset remaining;
            if (!remaining.try_set((body_len - pos).value())) return false;
            const ChunkStatus status = probe.feed(conn.recv_buf.data() + (kHeaderEnd + pos).index(),
                                                  remaining.value(),
                                                  &consumed,
                                                  &out_start,
                                                  &out_len);
            BufferOffset consumed_bytes;
            if (!consumed_bytes.try_set(consumed) || consumed > remaining.value() ||
                consumed == 0 || status == ChunkStatus::Error ||
                !pos.try_set((pos + consumed_bytes).value()))
                return false;
        }
        if (probe.state != ChunkedParser::State::Complete) return false;
        conn.req_body_mode = BodyMode::Chunked;
        conn.req_body_remaining = 0;
        conn.req_chunk_parser = probe;
        conn.req_initial_send_len = (kHeaderEnd + pos).value();
        conn.downstream_req_size = conn.req_initial_send_len;
        conn.req_size = conn.req_initial_send_len;
        return true;
    }
    if (body_len.value() != 0) return false;
    conn.req_body_mode = BodyMode::None;
    conn.req_body_remaining = 0;
    conn.req_initial_send_len = parser.header_end;
    return true;
}

template <typename Loop>
inline bool ordinary_local_response_may_persist(Loop* loop,
                                                const Connection& conn,
                                                bool terminal_baseline) {
    return terminal_baseline && !loop->is_draining() && conn.req_client_keep_alive &&
           ordinary_local_response_request_boundary_reusable(conn);
}

inline HttpVersion ordinary_local_response_version(const Connection& conn) {
    if (conn.protocol != ConnProtocol::Http11) return HttpVersion::Http11;
    if (conn.req_http_version == std::to_underlying(HttpVersion::Http10))
        return HttpVersion::Http10;
    if (conn.req_http_version == std::to_underlying(HttpVersion::Http11))
        return HttpVersion::Http11;
    return HttpVersion::Http11;
}

inline bool exact_strict_local_response_base_request_shape_is_admitted(const Connection& conn) {
    // io_uring TLS parses decrypted application bytes into the same receive
    // buffer. Admit only an established engine; a forged tls_active flag or
    // an unfinished handshake must not broaden the strict request domain.
    const bool transport_ready =
        !conn.tls_active || (conn.uses_iouring_tls() && conn.tls_handshake_complete);
    return conn.protocol == ConnProtocol::Http11 && transport_ready && conn.h2.empty() &&
           conn.req_strict_h1_complete &&
           conn.req_http_version == std::to_underlying(HttpVersion::Http11) &&
           conn.req_path_canon.ptr != nullptr && !conn.req_target_has_fragment &&
           !conn.req_malformed && !conn.req_wants_upgrade &&
           !conn.req_client_has_transfer_encoding && !conn.req_client_has_te &&
           !conn.req_client_has_expect && !conn.req_client_has_upgrade_header &&
           conn.req_body_mode == BodyMode::None && conn.req_body_remaining == 0 &&
           !conn.request_body_fully_buffered && !conn.req_body_streamed &&
           conn.req_header_end != 0 &&
           range_int{conn.req_header_end}.value() == conn.req_initial_send_len &&
           conn.req_initial_send_len == range_int{conn.recv_buf.len()}.value();
}

inline bool exact_strict_local_response_common_request_shape_is_admitted(const Connection& conn) {
    const auto method = static_cast<LogHttpMethod>(conn.req_method);
    return exact_strict_local_response_base_request_shape_is_admitted(conn) &&
           (method == LogHttpMethod::Get || method == LogHttpMethod::Head ||
            method == LogHttpMethod::Post || method == LogHttpMethod::Options);
}

inline bool exact_strict_local_response_header_absent_framing_is_admitted(const Connection& conn) {
    return !conn.req_client_has_content_length && conn.req_client_content_length_count == 0 &&
           conn.req_content_length == 0;
}

enum class SlashNormalizedExactSelectionState : u8 {
    InvalidInput = 0,
    Miss = 1,
    Match = 2,
};

struct SlashNormalizedExactSelectionResult {
    SlashNormalizedExactSelectionState state;
    u16 policy_id;
};

// Select from a validated mixed-view exact table using only the checked H1
// full-target witness. This function owns no persistent normalized storage and
// never changes the recv/log/forward target. OutputOverflow is a proven miss
// for the normalized view but still permits an exact match against the complete
// Raw view.
template <typename ConfigView>
inline SlashNormalizedExactSelectionResult select_slash_normalized_exact_strict_local_response(
    const Connection& conn, const ConfigView& config, u8 method_key) {
    const SlashNormalizedExactSelectionResult invalid{
        SlashNormalizedExactSelectionState::InvalidInput, 0};
    if (!config.has_slash_normalized_exact_strict_local_response_inventory() ||
        conn.req_target_has_fragment || method_key == kRouteMethodInvalid ||
        method_key == kRouteMethodAny ||
        route_method_slot_from_key(method_key) == kRouteMethodSlotInvalid)
        return invalid;

    const auto raw_witness = conn.checked_raw_request_target();
    if (raw_witness.state != RawRequestTargetWitnessState::Valid) return invalid;

    char normalized[kMaxExactPathViewLen]{};
    u32 normalized_len = 0;
    const auto normalized_result = normalize_exact_path_slashes(
        raw_witness.target, normalized, sizeof(normalized), &normalized_len);
    if (normalized_result == ExactPathNormalizationResult::InvalidInput) return invalid;
    if (normalized_result == ExactPathNormalizationResult::OutputOverflow) {
        const u16 raw_policy_id =
            config.match_exact_strict_local_response(raw_witness.target, method_key);
        return raw_policy_id != 0
                   ? SlashNormalizedExactSelectionResult{SlashNormalizedExactSelectionState::Match,
                                                         raw_policy_id}
                   : SlashNormalizedExactSelectionResult{SlashNormalizedExactSelectionState::Miss,
                                                         0};
    }

    const auto match = config.match_exact_strict_local_response_views(
        raw_witness.target, Str{normalized, normalized_len}, method_key);
    if (match.state == ExactStrictLocalResponseMatchState::InvalidInput) return invalid;
    if (match.state == ExactStrictLocalResponseMatchState::Match)
        return {SlashNormalizedExactSelectionState::Match, match.policy_id};
    return {SlashNormalizedExactSelectionState::Miss, 0};
}

inline bool pre_route_strict_local_response_wire_is_admitted(const Connection& conn,
                                                             u8 selected_method_key) {
    if (selected_method_key == kRouteMethodAny ||
        route_method_slot_from_key(selected_method_key) == kRouteMethodSlotInvalid ||
        conn.recv_buf.data() == nullptr || conn.recv_buf.len() == 0)
        return false;
    const auto metadata_method = static_cast<LogHttpMethod>(conn.req_method);
    if (metadata_method == LogHttpMethod::Other ||
        route_method_key(metadata_method) != selected_method_key)
        return false;

    HttpParser parser;
    ParsedRequest request;
    parser.reset();
    request.reset();
    if (parser.parse(conn.recv_buf.data(), conn.recv_buf.len(), &request) !=
            ParseStatus::Complete ||
        parser.header_end != conn.recv_buf.len() || request.method == HttpMethod::Unknown ||
        route_method_key(request.method) != selected_method_key ||
        request.version != HttpVersion::Http11 || request.path.ptr == nullptr ||
        request.path.len.value() == 0 || request.path.ptr[0] != '/' ||
        request.path_canon.ptr == nullptr || request.target_has_fragment ||
        request.has_content_length || request.content_length_count != 0 || request.chunked ||
        request.transfer_encoding != RequestTransferEncoding::None || request.upgrade ||
        request.has_upgrade_header || !request.connection_close)
        return false;
    for (i64 i = 0; i < request.path.len.value(); i++)
        if (request.path.ptr[i] == '?' || request.path.ptr[i] == '#') return false;

    bool host_seen = false;
    bool connection_seen = false;
    for (i64 i = 0; i < range_int{request.header_count}.value(); i++) {
        const Header& header = request.headers[i];
        if (http_header_name_eq_ci(header.name.ptr, header.name.len.value(), "host", 4)) {
            if (host_seen || header.value.len.value() == 0) return false;
            host_seen = true;
        } else if (http_header_name_eq_ci(
                       header.name.ptr, header.name.len.value(), "connection", 10)) {
            if (connection_seen || header.value.len.value() != 5 ||
                !http_header_name_eq_ci(header.value.ptr, header.value.len.value(), "close", 5))
                return false;
            connection_seen = true;
        } else if (http_header_name_eq_ci(
                       header.name.ptr, header.name.len.value(), "content-length", 14) ||
                   http_header_name_eq_ci(
                       header.name.ptr, header.name.len.value(), "transfer-encoding", 17) ||
                   http_header_name_eq_ci(header.name.ptr, header.name.len.value(), "te", 2) ||
                   http_header_name_eq_ci(header.name.ptr, header.name.len.value(), "expect", 6) ||
                   http_header_name_eq_ci(header.name.ptr, header.name.len.value(), "upgrade", 7)) {
            return false;
        }
    }
    return host_seen && connection_seen;
}

inline bool pre_route_strict_local_response_request_is_admitted(const Connection& conn,
                                                                u8 selected_method_key) {
    const bool exact_close =
        !conn.req_keep_alive && !conn.req_client_keep_alive && conn.req_client_connection_close &&
        conn.req_client_connection_close_exact && conn.req_client_connection_count == 1;
    return exact_strict_local_response_base_request_shape_is_admitted(conn) &&
           exact_strict_local_response_header_absent_framing_is_admitted(conn) && exact_close &&
           conn.req_client_transfer_encoding == RequestTransferEncoding::None &&
           http1_pipeline_request_is_legacy(conn) && conn.downstream_completed_request_count == 0 &&
           pre_route_strict_local_response_wire_is_admitted(conn, selected_method_key) &&
           !conn.epoch_held && !conn.http1_pipeline_boundary_owners_settled &&
           conn.pipeline_stash_len == 0 && conn.send_buf.len() == 0 && conn.send_progress == 0 &&
           !conn.send_armed && conn.on_send == nullptr && conn.resp_status == 0 &&
           conn.response_read_deadline_owner_is_neutral() && conn.http1_prebuilt_wait == 0 &&
           conn.http1_prebuilt_disposition == Http1RequestBufferDisposition::None &&
           conn.http1_prebuilt_request_prefix_len == 0 &&
           conn.http1_prebuilt_response_proof_is_neutral() && !conn.http1_boundary_deferred &&
           !conn.http1_boundary_ready && conn.http1_boundary_successor_episode == 0 &&
           !conn.upstream_episode_quarantined && http1_pipeline_successor_tombstone_is_safe(conn) &&
           http1_pipeline_successor_upstream_owners_are_neutral(conn) &&
           !conn.request_upload_complete && conn.retry_req_send_len == 0 &&
           conn.upstream_attempts == 0;
}

inline bool exact_strict_local_response_common_request_is_admitted(const Connection& conn) {
    return exact_strict_local_response_common_request_shape_is_admitted(conn) &&
           exact_strict_local_response_header_absent_framing_is_admitted(conn);
}

inline bool exact_strict_local_response_single_cl0_post_request_is_admitted(
    const Connection& conn) {
    const bool exact_close =
        !conn.req_keep_alive && !conn.req_client_keep_alive && conn.req_client_connection_close &&
        conn.req_client_connection_close_exact && conn.req_client_connection_count == 1;
    return exact_strict_local_response_common_request_shape_is_admitted(conn) &&
           conn.req_method == std::to_underlying(LogHttpMethod::Post) &&
           conn.req_client_has_content_length && conn.req_client_content_length_count == 1 &&
           conn.req_content_length == 0 && exact_close && http1_pipeline_request_is_legacy(conn);
}

inline bool exact_strict_local_response_fresh_method_pair_is_supported(
    LogHttpMethod metadata_method, HttpMethod raw_method) {
    return (metadata_method == LogHttpMethod::Delete && raw_method == HttpMethod::DELETE) ||
           (metadata_method == LogHttpMethod::Put && raw_method == HttpMethod::PUT) ||
           (metadata_method == LogHttpMethod::Patch && raw_method == HttpMethod::PATCH);
}

inline bool exact_strict_local_response_fresh_method_wire_is_admitted(
    const Connection& conn,
    LogHttpMethod expected_metadata_method,
    HttpMethod expected_raw_method) {
    if (!exact_strict_local_response_fresh_method_pair_is_supported(expected_metadata_method,
                                                                    expected_raw_method))
        return false;
    if (conn.recv_buf.data() == nullptr || conn.recv_buf.len() == 0) return false;
    HttpParser parser;
    ParsedRequest request;
    parser.reset();
    request.reset();
    if (parser.parse(conn.recv_buf.data(), conn.recv_buf.len(), &request) !=
            ParseStatus::Complete ||
        parser.header_end != conn.recv_buf.len() || request.method != expected_raw_method ||
        request.version != HttpVersion::Http11 || request.path.ptr == nullptr ||
        request.path.len.value() == 0 || request.path.ptr[0] != '/' ||
        request.path_canon.ptr == nullptr || request.has_content_length ||
        request.content_length_count != 0 || request.chunked ||
        request.transfer_encoding != RequestTransferEncoding::None || request.upgrade ||
        request.has_upgrade_header || !request.connection_close)
        return false;

    for (i64 i = 0; i < request.path.len.value(); i++)
        if (request.path.ptr[i] == '?' || request.path.ptr[i] == '#') return false;

    decltype(request.header_count) connection_count = 0;
    for (decltype(request.header_count) i = 0; i < request.header_count; i++) {
        const Header& header = request.headers[i];
        if (http_header_name_eq_ci(header.name.ptr, header.name.len.value(), "connection", 10)) {
            if (connection_count != 0 || header.value.len.value() != 5 ||
                !http_header_name_eq_ci(header.value.ptr, header.value.len.value(), "close", 5))
                return false;
            connection_count = 1;
        } else if (http_header_name_eq_ci(
                       header.name.ptr, header.name.len.value(), "content-length", 14) ||
                   http_header_name_eq_ci(
                       header.name.ptr, header.name.len.value(), "transfer-encoding", 17) ||
                   http_header_name_eq_ci(header.name.ptr, header.name.len.value(), "te", 2) ||
                   http_header_name_eq_ci(header.name.ptr, header.name.len.value(), "expect", 6) ||
                   http_header_name_eq_ci(header.name.ptr, header.name.len.value(), "upgrade", 7)) {
            return false;
        }
    }
    return connection_count == 1;
}

inline bool exact_strict_local_response_fresh_method_request_is_admitted(
    const Connection& conn,
    LogHttpMethod expected_metadata_method,
    HttpMethod expected_raw_method) {
    if (!exact_strict_local_response_fresh_method_pair_is_supported(expected_metadata_method,
                                                                    expected_raw_method))
        return false;
    const bool exact_close =
        !conn.req_keep_alive && !conn.req_client_keep_alive && conn.req_client_connection_close &&
        conn.req_client_connection_close_exact && conn.req_client_connection_count == 1;
    return exact_strict_local_response_base_request_shape_is_admitted(conn) &&
           conn.req_method == std::to_underlying(expected_metadata_method) &&
           exact_strict_local_response_header_absent_framing_is_admitted(conn) && exact_close &&
           conn.req_client_transfer_encoding == RequestTransferEncoding::None &&
           http1_pipeline_request_is_legacy(conn) && conn.downstream_completed_request_count == 0 &&
           exact_strict_local_response_fresh_method_wire_is_admitted(
               conn, expected_metadata_method, expected_raw_method) &&
           !conn.http1_pipeline_boundary_owners_settled && conn.pipeline_stash_len == 0 &&
           conn.send_buf.len() == 0 && conn.send_progress == 0 && !conn.send_armed &&
           conn.on_send == nullptr && conn.response_read_deadline_owner_is_neutral() &&
           conn.http1_prebuilt_wait == 0 &&
           conn.http1_prebuilt_disposition == Http1RequestBufferDisposition::None &&
           conn.http1_prebuilt_request_prefix_len == 0 &&
           conn.http1_prebuilt_response_proof_is_neutral() && !conn.http1_boundary_deferred &&
           !conn.http1_boundary_ready && conn.http1_boundary_successor_episode == 0 &&
           !conn.upstream_episode_quarantined && http1_pipeline_successor_tombstone_is_safe(conn) &&
           http1_pipeline_successor_upstream_owners_are_neutral(conn) &&
           !conn.request_upload_complete && conn.retry_req_send_len == 0 &&
           conn.upstream_attempts == 0;
}

inline bool exact_strict_local_response_delete_wire_is_admitted(const Connection& conn) {
    return exact_strict_local_response_fresh_method_wire_is_admitted(
        conn, LogHttpMethod::Delete, HttpMethod::DELETE);
}

inline bool exact_strict_local_response_delete_request_is_admitted(const Connection& conn) {
    return exact_strict_local_response_fresh_method_request_is_admitted(
        conn, LogHttpMethod::Delete, HttpMethod::DELETE);
}

inline bool exact_strict_local_response_put_wire_is_admitted(const Connection& conn) {
    return exact_strict_local_response_fresh_method_wire_is_admitted(
        conn, LogHttpMethod::Put, HttpMethod::PUT);
}

inline bool exact_strict_local_response_put_request_is_admitted(const Connection& conn) {
    return exact_strict_local_response_fresh_method_request_is_admitted(
        conn, LogHttpMethod::Put, HttpMethod::PUT);
}

inline bool exact_strict_local_response_patch_wire_is_admitted(const Connection& conn) {
    return exact_strict_local_response_fresh_method_wire_is_admitted(
        conn, LogHttpMethod::Patch, HttpMethod::PATCH);
}

inline bool exact_strict_local_response_patch_request_is_admitted(const Connection& conn) {
    return exact_strict_local_response_fresh_method_request_is_admitted(
        conn, LogHttpMethod::Patch, HttpMethod::PATCH);
}

inline bool exact_strict_local_response_request_is_admitted(const Connection& conn) {
    if (exact_strict_local_response_common_request_is_admitted(conn)) {
        if (http1_pipeline_request_is_legacy(conn)) return true;
        const bool exact_close = !conn.req_keep_alive && !conn.req_client_keep_alive &&
                                 conn.req_client_connection_close &&
                                 conn.req_client_connection_close_exact &&
                                 conn.req_client_connection_count == 1;
        return http1_pipeline_request_is_current_successor(conn) &&
               conn.req_method == std::to_underlying(LogHttpMethod::Get) && exact_close &&
               conn.http1_pipeline_boundary_owners_settled &&
               range_int{conn.recv_buf.len()}.value() == conn.req_initial_send_len &&
               conn.pipeline_stash_len == 0 && conn.send_buf.len() == 0 &&
               conn.send_progress == 0 && !conn.send_armed && conn.on_send == nullptr &&
               conn.req_start_us != 0 && !conn.epoch_held &&
               conn.response_read_deadline_owner_is_neutral() && conn.http1_prebuilt_wait == 0 &&
               conn.http1_prebuilt_disposition == Http1RequestBufferDisposition::None &&
               conn.http1_prebuilt_request_prefix_len == 0 &&
               conn.http1_prebuilt_response_proof_is_neutral() && !conn.http1_boundary_deferred &&
               !conn.http1_boundary_ready && conn.http1_boundary_successor_episode == 0 &&
               !conn.upstream_episode_quarantined &&
               http1_pipeline_successor_tombstone_is_safe(conn) &&
               http1_pipeline_successor_upstream_owners_are_neutral(conn) &&
               conn.retry_req_send_len == 0 && conn.upstream_attempts <= 1;
    }
    if (exact_strict_local_response_single_cl0_post_request_is_admitted(conn)) return true;
    if (exact_strict_local_response_delete_request_is_admitted(conn)) return true;
    if (exact_strict_local_response_put_request_is_admitted(conn)) return true;
    return exact_strict_local_response_patch_request_is_admitted(conn);
}
bool pipeline_stash(Connection& conn);
// Recover bytes stashed for a successor request. WebSocket post-upgrade bytes
// use the same storage recovery but are not an HTTP/1 pipeline transition.
PipelineTransitionResult pipeline_recover(Connection& conn, bool count_transition = true);
void capture_stage_headers(Connection& conn, CaptureSlice* slice);
const char* status_reason(u16 code);
// Envoy H1 profile: full `CodeUtility::toString` phrase table
// (source/common/http/codes.cc, Envoy v1.39.1), independent of the much
// narrower `status_reason` table above used by the legacy local-response
// formatters. Covers every status the `header_order: .upstream` admission
// in `build_upstream_order_response_headers` accepts (200..599 minus the
// no-body exclusions 204/205/304): every code Envoy names gets its exact
// phrase, and any admitted-but-unnamed code (e.g. 299) gets "Unknown" --
// mirroring `CodeUtility::toString`'s own fallthrough for an unmatched
// `Code` value -- rather than being rejected. Only fails (returns false)
// when `out` is null; every `u16` code otherwise gets a phrase.
bool canonical_status_reason(u16 code, Str* out);
void format_static_response(Connection& conn,
                            u16 code,
                            bool keep_alive,
                            bool headers_only = false,
                            HttpVersion response_version = HttpVersion::Http11);
inline bool http1_request_is_head(const Connection& conn) {
    return conn.req_method == std::to_underlying(LogHttpMethod::Head);
}
// Custom-body variant: writes status line + Content-Length matching
// body_len + default Content-Type (text/plain; charset=utf-8) + body
// bytes. For codes that must have no body (1xx / 204 / 304) falls
// back to format_static_response.
void format_response_with_body(Connection& conn,
                               u16 code,
                               const char* body_data,
                               u32 body_len,
                               bool keep_alive,
                               bool headers_only = false,
                               HttpVersion response_version = HttpVersion::Http11);

// Custom-headers variant: emits each `headers[i]` pair (indexed
// [0, header_count)) before the blank line. If any user-supplied key
// case-insensitively matches "Content-Type", the default text/plain
// Content-Type is suppressed so the user's value wins. User-supplied
// "Content-Length" is skipped — the formatter recomputes it from
// `body_len` to keep the framing honest. For codes that must have no
// body (1xx / 204 / 304), headers are still emitted (they can be
// meaningful on 204/304, e.g. Cache-Control) but the body is omitted
// per spec. If the precomputed response size won't fit in the
// connection's send_buf, fails closed with a 500 + Connection: close.
//
// `body_is_fallback_reason_phrase` tells the formatter the body bytes
// are a system-generated status-reason phrase (e.g. "OK" after an
// invalid body_idx config mismatch), not user content. In that case
// the default Content-Type is suppressed even when body_len > 0 —
// matches format_static_response's wire shape so the "fallback"
// semantic is consistent regardless of whether custom headers were
// present.
// `suppress_default_content_type` is a tombstone from a committed
// Content-Type removal. It preserves an intentional absence even when
// no effective header remains to suppress the normal text/plain default.
struct ResponseHeaderKV {
    const char* key_data;
    i64 key_len;
    const char* value_data;
    i64 value_len;
};
// `headers_only` omits the successful-response body, for either staged-body
// ownership or HEAD; `fallback_headers_only` carries HEAD semantics into overflow.
bool format_response_with_body_and_headers(Connection& conn,
                                           u16 code,
                                           const char* body_data,
                                           u32 body_len,
                                           const ResponseHeaderKV* headers,
                                           u32 header_count,
                                           bool keep_alive,
                                           bool body_is_fallback_reason_phrase = false,
                                           bool suppress_default_content_type = false,
                                           bool headers_only = false,
                                           bool fallback_headers_only = false,
                                           HttpVersion response_version = HttpVersion::Http11);

inline Str find_h1_request_header(const u8* buf, i64 header_end, Str target_name) noexcept {
    if (!buf || header_end <= 0 || target_name.len.value() == 0) return {};
    i64 pos = 0;
    // Skip request line.
    while (pos < header_end && buf[pos] != '\n') ++pos;
    if (pos < header_end) ++pos;
    while (pos < header_end) {
        i64 line_end = pos;
        while (line_end < header_end && buf[line_end] != '\n') ++line_end;
        i64 trimmed_end = line_end;
        if (trimmed_end > pos && buf[trimmed_end - 1] == '\r') --trimmed_end;
        if (trimmed_end == pos) break;
        i64 colon = pos;
        while (colon < trimmed_end && buf[colon] != ':') ++colon;
        if (colon < trimmed_end && http_header_name_eq_ci(reinterpret_cast<const char*>(buf + pos),
                                                          colon - pos,
                                                          target_name.ptr,
                                                          target_name.len.value())) {
            i64 val_start = colon + 1;
            while (val_start < trimmed_end && (buf[val_start] == ' ' || buf[val_start] == '\t'))
                ++val_start;
            i64 val_end = trimmed_end;
            while (val_end > val_start && (buf[val_end - 1] == ' ' || buf[val_end - 1] == '\t'))
                --val_end;
            return Str(reinterpret_cast<const char*>(buf + val_start), val_end - val_start);
        }
        pos = line_end + 1;
    }
    return {};
}

inline bool format_h1_response_with_optional_compression(
    Connection& conn,
    u16 code,
    const char* body_data,
    u32 body_len,
    const ResponseHeaderKV* headers,
    u32 header_count,
    bool keep_alive,
    bool body_is_fallback_reason_phrase = false,
    bool suppress_default_content_type = false,
    bool headers_only = false,
    bool fallback_headers_only = false,
    HttpVersion response_version = HttpVersion::Http11) {
    if (conn.active_compress.enabled() && conn.negotiated_encoding != HttpEncoding::Identity &&
        !headers_only && !body_is_fallback_reason_phrase && body_data != nullptr && body_len > 0) {
        const HttpCompressPolicy policy = conn.active_compress.to_policy();
        HttpResponseCompressMeta meta{};
        meta.status_code = static_cast<i32>(code);
        meta.is_head_request = fallback_headers_only;
        meta.has_content_length = true;
        meta.content_length = static_cast<i64>(body_len);
        bool has_ct = false;
        Str vary_val{};
        i64 etag_idx = -1;
        for (u32 i = 0; i < header_count; ++i) {
            const auto& h = headers[i];
            if (http_header_name_eq_ci(h.key_data, h.key_len, "Content-Type", 12)) {
                meta.content_type = Str(h.value_data, h.value_len);
                has_ct = true;
            } else if (http_header_name_eq_ci(h.key_data, h.key_len, "Content-Encoding", 16)) {
                meta.content_encoding = Str(h.value_data, h.value_len);
            } else if (http_header_name_eq_ci(h.key_data, h.key_len, "Cache-Control", 13)) {
                meta.cache_control = Str(h.value_data, h.value_len);
            } else if (http_header_name_eq_ci(h.key_data, h.key_len, "Content-Range", 13)) {
                meta.content_range = Str(h.value_data, h.value_len);
            } else if (http_header_name_eq_ci(h.key_data, h.key_len, "Vary", 4)) {
                vary_val = Str(h.value_data, h.value_len);
            } else if (http_header_name_eq_ci(h.key_data, h.key_len, "ETag", 4)) {
                etag_idx = static_cast<i64>(i);
            }
        }
        if (!has_ct && !suppress_default_content_type) {
            meta.content_type = lit_str("text/plain");
        }
        constexpr i64 kMaxCompBuf = 65536;
        if (http_should_compress_response(meta, policy) &&
            static_cast<i64>(body_len) <= kMaxCompBuf) {
            u8 comp_buf[kMaxCompBuf];
            i64 comp_len = 0;
            if (http_compress_oneshot(conn.negotiated_encoding,
                                      policy,
                                      reinterpret_cast<const u8*>(body_data),
                                      static_cast<i64>(body_len),
                                      comp_buf,
                                      kMaxCompBuf,
                                      &comp_len,
                                      true) &&
                comp_len > 0 && comp_len <= 0x7fffffffLL) {
                constexpr u32 kMaxOutHeaders =
                    RouteConfig::kMaxHeadersPerSet + Connection::kMaxRespHeaderMutations + 2u;
                ResponseHeaderKV out_hdrs[kMaxOutHeaders];
                u32 out_count = 0;
                char weak_etag[256];
                i64 weak_etag_len = 0;
                for (u32 i = 0; i < header_count && out_count < kMaxOutHeaders; ++i) {
                    out_hdrs[out_count] = headers[i];
                    if (static_cast<i64>(i) == etag_idx &&
                        http_compress_weaken_etag(Str(headers[i].value_data, headers[i].value_len),
                                                  weak_etag,
                                                  static_cast<i64>(sizeof(weak_etag)),
                                                  &weak_etag_len)) {
                        out_hdrs[out_count].value_data = weak_etag;
                        out_hdrs[out_count].value_len = weak_etag_len;
                    }
                    ++out_count;
                }
                const Str enc_tok = http_encoding_token(conn.negotiated_encoding);
                if (out_count < kMaxOutHeaders) {
                    out_hdrs[out_count++] = {
                        "Content-Encoding", 16, enc_tok.ptr, enc_tok.len.value()};
                }
                if (!http_vary_covers_accept_encoding(vary_val) && out_count < kMaxOutHeaders) {
                    out_hdrs[out_count++] = {"Vary", 4, "Accept-Encoding", 15};
                }
                return format_response_with_body_and_headers(
                    conn,
                    code,
                    reinterpret_cast<const char*>(comp_buf),
                    static_cast<u32>(comp_len),
                    out_hdrs,
                    out_count,
                    keep_alive,
                    false,
                    suppress_default_content_type,
                    false,
                    fallback_headers_only,
                    response_version);
            }
        }
    }
    return format_response_with_body_and_headers(conn,
                                                 code,
                                                 body_data,
                                                 body_len,
                                                 headers,
                                                 header_count,
                                                 keep_alive,
                                                 body_is_fallback_reason_phrase,
                                                 suppress_default_content_type,
                                                 headers_only,
                                                 fallback_headers_only,
                                                 response_version);
}

inline bool apply_request_policy(Connection& conn, const sockaddr_in& endpoint, u16 policy_id);
[[nodiscard]] inline bool materialize_request_target_transform(Connection& conn,
                                                               const RouteConfig& config);
[[nodiscard]] inline bool build_redirect_response(const Connection& conn,
                                                  const RouteConfig& config,
                                                  u16 policy_id,
                                                  u8* out,
                                                  i64 out_cap,
                                                  i64* out_len);
inline bool stage_redirect_response(Connection& conn, const RouteConfig& config, u16 policy_id);
enum class RequestPolicyBodyState : u8 { Invalid, Complete, Waiting };
RequestPolicyBodyState inspect_request_policy_body(const Connection& conn, u16 policy_id);
inline bool request_policy_body_response_domain(const Connection& conn);
inline bool request_policy_body_response_admitted(const Connection& conn);
inline bool strict_response_upload_ready(const Connection& conn);
inline bool response_policy_runtime_supported(const ForwardResponsePolicySpec& policy);
inline bool failure_policy_runtime_supported(const ForwardFailurePolicySpec& policy);
inline bool forward_policy_head_modes_compatible(const RouteConfig& config,
                                                 u16 response_policy_id,
                                                 u16 failure_policy_id,
                                                 u16 timeout_failure_policy_id = 0);
inline bool response_policy_suppress_head_admitted(const Connection& conn,
                                                   const ForwardResponsePolicySpec& policy,
                                                   bool paired_failure,
                                                   u16 request_policy_id);
inline ResponseReadDeadlineProfile classify_response_read_deadline_profile(
    const Connection& conn,
    const ForwardResponsePolicySpec& response,
    const ForwardFailurePolicySpec& failure,
    const ForwardFailurePolicySpec& timeout,
    ForwardResponseBufferingMode buffering,
    u16 request_policy_id);
inline bool build_timeout_failure_policy_response(const Connection& conn,
                                                  const RouteConfig& config,
                                                  bool suppress_body,
                                                  u8* out,
                                                  u32 out_cap,
                                                  u32* out_len);
inline bool build_failure_policy_response(const Connection& conn,
                                          const RouteConfig& config,
                                          bool suppress_body,
                                          u8* out,
                                          u32 out_cap,
                                          u32* out_len);
template <typename Loop>
inline void reject_request_policy(Loop* loop, Connection& conn);
template <typename Loop>
inline void reject_response_policy(Loop* loop, Connection& conn);
template <typename Loop>
inline void respond_upstream_connect_failure(Loop* loop,
                                             Connection& conn,
                                             bool fresh_connect_failure = false);
enum class ValidatedPreconnectFailureSite : u8 { SocketCreate, ConnectSubmit };
template <typename Loop>
inline void respond_validated_preconnect_failure(Loop* loop,
                                                 Connection& conn,
                                                 ValidatedPreconnectFailureSite site);
template <typename Loop>
inline void respond_validated_connect_completion_failure(Loop* loop,
                                                         Connection& conn,
                                                         const IoEvent& ev);
void prepare_early_response_state(Connection& conn);
u32 consume_upstream_sent(Connection& conn);

extern const char kResponse200[];
extern const char kResponse200Close[];

struct ResponseReadDeadlineFixedUploadRequest {
    u32 header_end = 0;
    u32 content_length = 0;
    u32 total_length = 0;
};

inline bool inspect_response_read_deadline_coalesced_get_phase1(const Connection& conn,
                                                                ParsedRequest* parsed = nullptr) {
    if (conn.recv_buf.data() == nullptr || conn.req_initial_send_len == 0 ||
        conn.req_initial_send_len != range_int{conn.req_header_end}.value() ||
        conn.req_initial_send_len >= range_int{conn.recv_buf.len()}.value() ||
        conn.req_initial_send_len > conn.recv_buf.capacity() ||
        conn.protocol != ConnProtocol::Http11 ||
        (conn.tls_active && !response_read_deadline_tls_http11_engine_is_stable(conn)) ||
        !conn.h2.empty() || conn.req_method != u8(LogHttpMethod::Get) ||
        conn.req_http_version != std::to_underlying(HttpVersion::Http11) ||
        !response_read_deadline_default_persistence_is_stable(conn) ||
        conn.req_client_has_content_length || conn.req_client_has_transfer_encoding ||
        conn.req_client_has_te || conn.req_client_has_expect ||
        conn.req_client_has_upgrade_header ||
        !request_connection_restates_default_persistence(conn) ||
        conn.req_body_mode != BodyMode::None || conn.req_body_remaining != 0 ||
        conn.request_body_fully_buffered || conn.req_body_streamed || conn.req_malformed ||
        conn.req_wants_upgrade || conn.req_path_canon.ptr == nullptr || conn.pipeline_depth != 0 ||
        conn.pipeline_stash_len != 0 || conn.retry_req_send_len != 0 ||
        conn.response_mutations_snapshotted || conn.target_transform_recorded ||
        conn.req_path_overridden || conn.req_header_override_count != 0 ||
        conn.req_header_override_overflow || conn.resp_header_mutation_count != 0 ||
        conn.resp_header_mutation_pending_count != 0 ||
        conn.resp_header_mutation_pending_overflow || conn.resp_header_mutation_overflow ||
        conn.upstream_fd >= 0 || conn.upstream_reused || conn.upstream_attempts != 0)
        return false;
    HttpParser parser;
    ParsedRequest request;
    parser.reset();
    request.reset();
    if (parser.parse(conn.recv_buf.data(), conn.req_header_end, &request) !=
            ParseStatus::Complete ||
        range_int{parser.header_end}.value() != conn.req_initial_send_len ||
        request.method != HttpMethod::GET || request.version != HttpVersion::Http11 ||
        request.path.ptr == nullptr || request.path.len.value() == 0 ||
        request.path.ptr[0] != '/' || request.has_content_length || request.chunked ||
        request.upgrade || request.has_upgrade_header)
        return false;
    decltype(request.header_count) host_count = 0;
    decltype(request.header_count) connection_count = 0;
    for (decltype(request.header_count) i = 0; i < request.header_count; ++i) {
        const Header& header = request.headers[i];
        const Str name = header.name;
        if (http_header_name_eq_ci(name.ptr, name.len.value(), "host", 4)) {
            if (host_count != 0 || header.value.len.value() == 0) return false;
            host_count = 1;
        } else if (http_header_name_eq_ci(name.ptr, name.len.value(), "connection", 10)) {
            if (!request_connection_field_restates_default_persistence(header, &connection_count))
                return false;
        } else if (http_header_name_eq_ci(name.ptr, name.len.value(), "content-length", 14) ||
                   http_header_name_eq_ci(name.ptr, name.len.value(), "transfer-encoding", 17) ||
                   http_header_name_eq_ci(name.ptr, name.len.value(), "te", 2) ||
                   http_header_name_eq_ci(name.ptr, name.len.value(), "expect", 6) ||
                   http_header_name_eq_ci(name.ptr, name.len.value(), "upgrade", 7)) {
            return false;
        }
    }
    if (host_count != 1) return false;
    if (parsed != nullptr) *parsed = request;
    return true;
}

inline bool inspect_response_read_deadline_fixed_upload_request(
    const Connection& conn,
    ResponseReadDeadlineProfile profile,
    ForwardResponseBufferingMode buffering,
    ResponseReadDeadlineFixedUploadRequest* out) {
    if (out == nullptr || conn.recv_buf.data() == nullptr || conn.recv_buf.len() == 0 ||
        !response_read_deadline_fixed_upload_profile_method_admitted(
            profile, conn.req_method, buffering))
        return false;
    HttpParser parser;
    ParsedRequest request;
    parser.reset();
    request.reset();
    if (parser.parse(conn.recv_buf.data(), conn.recv_buf.len(), &request) !=
            ParseStatus::Complete ||
        route_method_key(request.method) !=
            route_method_key(static_cast<LogHttpMethod>(conn.req_method)) ||
        request.version != HttpVersion::Http11 || request.path.ptr == nullptr ||
        request.path.len.value() == 0 || request.path.ptr[0] != '/' ||
        !request.has_content_length || request.content_length == 0 || request.chunked ||
        request.upgrade || request.has_upgrade_header)
        return false;
    decltype(request.header_count) host_count = 0;
    decltype(request.header_count) content_length_count = 0;
    decltype(request.header_count) connection_count = 0;
    const bool options = conn.req_method == std::to_underlying(LogHttpMethod::Options);
    for (decltype(request.header_count) i = 0; i < request.header_count; ++i) {
        const Header& header = request.headers[i];
        const Str name = header.name;
        if (http_header_name_eq_ci(name.ptr, name.len.value(), "host", 4)) {
            if (host_count != 0 || header.value.len.value() == 0) return false;
            host_count = 1;
        } else if (http_header_name_eq_ci(name.ptr, name.len.value(), "content-length", 14)) {
            if (content_length_count != 0) return false;
            content_length_count = 1;
        } else if (http_header_name_eq_ci(name.ptr, name.len.value(), "connection", 10)) {
            if (!request_connection_field_restates_default_persistence(header, &connection_count))
                return false;
        } else if (http_header_name_eq_ci(name.ptr, name.len.value(), "transfer-encoding", 17) ||
                   http_header_name_eq_ci(name.ptr, name.len.value(), "te", 2) ||
                   http_header_name_eq_ci(name.ptr, name.len.value(), "expect", 6) ||
                   http_header_name_eq_ci(name.ptr, name.len.value(), "upgrade", 7) ||
                   (options &&
                    (http_header_name_eq_ci(name.ptr, name.len.value(), "max-forwards", 12) ||
                     http_header_name_eq_ci(name.ptr, name.len.value(), "origin", 6) ||
                     (name.len.value() >= 15 &&
                      http_header_name_eq_ci(name.ptr, 15, "access-control-", 15))))) {
            return false;
        }
    }
    Http1BufferExtent content, total;
    if (host_count != 1 || content_length_count != 1 || !content.try_set(request.content_length) ||
        !total.try_set((range_int{parser.header_end} + content).value()) ||
        total > conn.recv_buf.capacity() || total < conn.recv_buf.len())
        return false;
    out->header_end = parser.header_end;
    out->content_length = content.to<decltype(out->content_length)>();
    out->total_length = total.to<decltype(out->total_length)>();
    return true;
}

inline bool inspect_response_read_deadline_fixed_upload_request(
    const Connection& conn,
    ForwardResponseBufferingMode buffering,
    ResponseReadDeadlineFixedUploadRequest* out) {
    return inspect_response_read_deadline_fixed_upload_request(
        conn,
        ResponseReadDeadlineProfile::FixedContentLengthUploadNonHeadContentLengthZero,
        buffering,
        out);
}

inline bool response_read_deadline_route_index(const RouteConfig& config,
                                               const RouteEntry* route,
                                               u16* out) {
    if (route == nullptr || out == nullptr) return false;
    for (u32 i = 0; i < config.route_count; ++i) {
        if (&config.routes[i] != route) continue;
        range_int<0, RouteConfig::kMaxRoutes> route_index;
        if (!route_index.try_set(i)) return false;
        *out = route_index.to<u16>();
        return true;
    }
    return false;
}

inline bool response_read_deadline_fixed_upload_route_stable(const Connection& conn,
                                                             bool require_complete) {
    const RouteConfig* config = conn.request_config.config_ptr();
    const auto& proof = conn.response_read_deadline_upload;
    if (config == nullptr || proof.route_index >= config->route_count ||
        proof.handler_generation == 0 || proof.handler_generation != conn.handler_gen ||
        proof.route_fn == nullptr)
        return false;
    const RouteEntry& pinned = config->routes[proof.route_index];
    if (pinned.action != RouteAction::JitHandler || pinned.fn != proof.route_fn ||
        pinned.needs_req_body || pinned.rate_limit.count != 0 || pinned.throttle_down_bps != 0 ||
        pinned.request_body_limit != 0 || pinned.http_cache_ttl != 0 || pinned.ws_terminate ||
        !forward_preflight_mode_can_own_runtime_deadline(pinned.forward_preflight_mode) ||
        pinned.preflight_forward_policy_bundle_id != conn.response_read_deadline_bundle_id ||
        pinned.method != conn.response_read_deadline_route_method ||
        !response_read_deadline_route_method_matches(conn.req_method, pinned.method))
        return false;
    RouteParam params[kMaxRouteParams]{};
    u32 param_count = 0;
    const u8 method_key = route_method_key(static_cast<LogHttpMethod>(conn.req_method));
    const RouteEntry* matched = config->match_canonical(conn.req_path_canon,
                                                        method_key,
                                                        params,
                                                        &param_count,
                                                        kMaxRouteParams,
                                                        conn.routing_host());
    if (matched != &pinned) return false;
    ResponseReadDeadlineFixedUploadRequest request{};
    if (!inspect_response_read_deadline_fixed_upload_request(conn,
                                                             conn.response_read_deadline_profile,
                                                             conn.response_read_deadline_buffering,
                                                             &request) ||
        request.header_end != proof.raw_header_end ||
        request.content_length != proof.raw_content_length ||
        request.total_length != proof.raw_total_length ||
        conn.req_header_end != proof.raw_header_end ||
        conn.req_content_length != range_int{proof.raw_content_length}.value() ||
        conn.req_initial_send_len != range_int{conn.recv_buf.len()}.value() ||
        conn.req_body_mode != BodyMode::ContentLength ||
        !request_connection_restates_default_persistence(conn) ||
        !conn.req_client_has_content_length || conn.req_client_has_transfer_encoding ||
        conn.req_client_has_te || conn.req_client_has_expect ||
        conn.req_client_has_upgrade_header || conn.req_malformed || conn.req_wants_upgrade ||
        conn.pipeline_depth != 0 || conn.pipeline_stash_len != 0 ||
        conn.request_body_fully_buffered || conn.req_body_streamed)
        return false;
    const Http1BufferExtent received = range_int{conn.recv_buf.len()};
    const Http1BufferExtent header = range_int{proof.raw_header_end};
    const Http1BufferExtent content = range_int{proof.raw_content_length};
    if (header > received.value()) return false;
    const auto buffered_body = (received - header).max(range_constant<0>());
    if (buffered_body > content.value()) return false;
    const auto remaining = content - buffered_body;
    if (remaining != conn.req_body_remaining) return false;
    return !require_complete ||
           (received == proof.raw_total_length && conn.req_body_remaining == 0);
}

template <typename Loop>
bool prepare_response_read_deadline_preflight_for_mode(Loop* loop,
                                                       Connection& conn,
                                                       const RouteEntry* route,
                                                       const RouteConfig* config,
                                                       ForwardPreflightMode expected_mode) {
    if (route == nullptr) return true;
    if (route->forward_preflight_mode == ForwardPreflightMode::None &&
        route->preflight_forward_policy_bundle_id == 0)
        return true;
    if (!forward_preflight_mode_valid(route->forward_preflight_mode) ||
        !forward_preflight_mode_can_own_runtime_deadline(route->forward_preflight_mode) ||
        route->forward_preflight_mode != expected_mode ||
        route->preflight_forward_policy_bundle_id == 0) {
        loop->close_conn(conn);
        return false;
    }
    constexpr bool supports_explicit_deadline = [] {
        if constexpr (requires { Loop::kSupportsExplicitFirstResponseDeadline; })
            return Loop::kSupportsExplicitFirstResponseDeadline;
        else
            return false;
    }();
    if constexpr (!supports_explicit_deadline) {
        loop->close_conn(conn);
        return false;
    } else {
        const u16 id = route->preflight_forward_policy_bundle_id;
        if (config == nullptr || conn.request_config.config_ptr() != config ||
            !config->policy_bundle_id_is_valid(id) || route->action != RouteAction::JitHandler ||
            route->fn == nullptr || route->needs_req_body || route->rate_limit.count != 0 ||
            route->throttle_down_bps != 0 || route->request_body_limit != 0 ||
            route->http_cache_ttl != 0 || route->ws_terminate ||
            conn.response_read_deadline_state != ResponseReadDeadlineState::None) {
            loop->close_conn(conn);
            return false;
        }
        const auto& bundle =
            config->policy_bundles
                [(range_int{id} - range_constant<1>()).max(range_constant<0>()).index()];
        const bool complete_buffering =
            forward_response_buffering_uses_content_length_machinery(bundle.response_buffering);
        if (!forward_response_buffering_mode_valid(bundle.response_buffering)) {
            loop->close_conn(conn);
            return false;
        }
        if (!response_read_timeout_seconds_valid(bundle.response_read_timeout_seconds) ||
            bundle.response_policy_id == 0 || bundle.failure_policy_id == 0 ||
            bundle.timeout_failure_policy_id == 0 ||
            !config->response_policy_id_is_valid(bundle.response_policy_id) ||
            !config->failure_policy_id_is_valid(bundle.failure_policy_id) ||
            !config->timeout_failure_policy_id_is_valid(bundle.timeout_failure_policy_id) ||
            !forward_policy_head_modes_compatible(*config,
                                                  bundle.response_policy_id,
                                                  bundle.failure_policy_id,
                                                  bundle.timeout_failure_policy_id)) {
            loop->close_conn(conn);
            return false;
        }
        const auto& response =
            config->response_policies[(range_int{bundle.response_policy_id} - range_constant<1>())
                                          .max(range_constant<0>())
                                          .index()];
        const auto& failure =
            config->failure_policies[(range_int{bundle.failure_policy_id} - range_constant<1>())
                                         .max(range_constant<0>())
                                         .index()];
        const auto& timeout =
            config->failure_policies[(range_int{bundle.timeout_failure_policy_id} -
                                      range_constant<1>())
                                         .max(range_constant<0>())
                                         .index()];
        const ResponseReadDeadlineProfile profile = classify_response_read_deadline_profile(
            conn, response, failure, timeout, bundle.response_buffering, conn.request_policy_id);
        const bool fixed_upload = response_read_deadline_profile_is_fixed_upload(profile);
        const bool header_only_head_explicit_close =
            profile == ResponseReadDeadlineProfile::HeaderOnlyHead &&
            bundle.response_buffering == ForwardResponseBufferingMode::None &&
            conn.req_method == std::to_underlying(LogHttpMethod::Head) &&
            !conn.req_client_keep_alive && conn.req_client_connection_close &&
            conn.req_client_connection_close_exact && conn.req_client_connection_count == 1 &&
            conn.pipeline_depth == 0 && conn.http1_pipeline_request_generation == 0;
        const bool preflight_downstream_close =
            complete_buffering &&
            profile == ResponseReadDeadlineProfile::BodylessNonHeadContentLengthZero &&
            !conn.req_client_keep_alive && conn.req_client_connection_close &&
            conn.req_client_connection_close_exact && conn.req_client_connection_count == 1;
        const bool downstream_close = preflight_downstream_close || header_only_head_explicit_close;
        const bool exact_bodyless_get_precise_preflight =
            profile == ResponseReadDeadlineProfile::BodylessNonHeadContentLengthZero &&
            forward_response_buffering_uses_content_length_machinery(bundle.response_buffering) &&
            conn.req_method == std::to_underlying(LogHttpMethod::Get) &&
            route->method == kRouteMethodGet && !conn.req_client_has_content_length &&
            conn.req_client_content_length_count == 0 &&
            (response_read_deadline_default_persistence_is_stable(conn) ||
             preflight_downstream_close) &&
            conn.pipeline_depth == 0 && conn.http1_pipeline_request_generation == 0 &&
            range_int{conn.recv_buf.len()}.value() == conn.req_initial_send_len;
        const bool tls_preflight_pending_recv_stable =
            expected_mode == ForwardPreflightMode::EagerDirect
                ? conn.tls_pending_on_recv == &on_header_received<Loop>
                : ((expected_mode == ForwardPreflightMode::AfterCanonicalSelection ||
                    expected_mode == ForwardPreflightMode::AfterRequestFramingSelection) &&
                   conn.tls_pending_on_recv == nullptr);
        const bool tls_bodyless_get_precise_preflight =
            !conn.tls_active ||
            ((exact_bodyless_get_precise_preflight ||
              (complete_buffering && route->method == kRouteMethodGet &&
               range_int{conn.recv_buf.len()}.value() > conn.req_initial_send_len &&
               inspect_response_read_deadline_coalesced_get_phase1(conn))) &&
             response_read_deadline_tls_http11_engine_is_stable(conn) &&
             tls_recv_callback_is_current<Loop>(conn) && tls_preflight_pending_recv_stable &&
             conn.tls_raw_send_owner_is_neutral() && conn.tls_single_shot_send_owner_is_neutral() &&
             !conn.tls_out_inflight && conn.tls_out_buf.len() == 0 && !conn.send_armed &&
             conn.tls_pending_on_send == nullptr);
        const bool pipeline_generation_stable =
            http1_pipeline_request_generation_provisional_is_stable(conn,
                                                                    profile,
                                                                    bundle.response_buffering,
                                                                    conn.req_method,
                                                                    route->method,
                                                                    downstream_close);
        ResponseReadDeadlineFixedUploadRequest upload_request{};
        u16 route_index = 0xffffu;
        if (response.version != ResponsePolicyVersion::Http11 ||
            response.framing != ResponsePolicyFraming::ContentLength ||
            response.connection != ResponsePolicyConnection::Request ||
            failure.version != ForwardFailurePolicyVersion::Http11 ||
            failure.status_code != kStatusBadGateway ||
            failure.connection != ForwardFailurePolicyConnection::Request ||
            timeout.version != ForwardFailurePolicyVersion::Http11 ||
            timeout.connection != ForwardFailurePolicyConnection::Request ||
            conn.protocol != ConnProtocol::Http11 || !tls_bodyless_get_precise_preflight ||
            conn.req_malformed ||
            (!fixed_upload && (conn.req_body_mode != BodyMode::None ||
                               conn.req_body_remaining != 0 || conn.request_body_fully_buffered)) ||
            conn.req_client_has_transfer_encoding || conn.req_client_has_te ||
            conn.req_client_has_expect || conn.req_client_has_upgrade_header ||
            conn.req_wants_upgrade || profile == ResponseReadDeadlineProfile::None ||
            (!request_connection_restates_default_persistence(conn) &&
             !(complete_buffering &&
               profile == ResponseReadDeadlineProfile::BodylessNonHeadContentLengthZero &&
               !conn.req_client_keep_alive && conn.req_client_connection_close &&
               conn.req_client_connection_close_exact && conn.req_client_connection_count == 1) &&
             !header_only_head_explicit_close) ||
            (complete_buffering &&
             ((profile != ResponseReadDeadlineProfile::BodylessNonHeadContentLengthZero &&
               !response_read_deadline_profile_is_fixed_upload(profile)) ||
              !response_read_deadline_non_head_method_admitted(conn.req_method) ||
              !complete_content_length_route_method_is_admitted(route->method) ||
              !response_read_deadline_route_method_matches(conn.req_method, route->method) ||
              conn.request_policy_id != 0 || conn.request_policy_body_pending ||
              conn.pending_forward_request_policy_id != 0 ||
              !admitted_complete_content_length_buffering_policies_valid(
                  response, failure, timeout))) ||
            !response_read_deadline_route_method_matches(conn.req_method, route->method) ||
            !pipeline_generation_stable ||
            (range_int{conn.recv_buf.len()}.value() != conn.req_initial_send_len &&
             !(complete_buffering && route->method == kRouteMethodGet &&
               inspect_response_read_deadline_coalesced_get_phase1(conn))) ||
            (fixed_upload && (!inspect_response_read_deadline_fixed_upload_request(
                                  conn, profile, bundle.response_buffering, &upload_request) ||
                              !response_read_deadline_route_index(*config, route, &route_index)))) {
            loop->close_conn(conn);
            return false;
        }
        if (!conn.next_response_read_deadline_generation()) {
            loop->close_conn(conn);
            return false;
        }
        conn.response_read_deadline_bundle_id = id;
        conn.response_read_deadline_seconds = bundle.response_read_timeout_seconds;
        conn.response_read_deadline_buffering = bundle.response_buffering;
        conn.response_read_deadline_profile = profile;
        conn.response_read_deadline_method = conn.req_method;
        conn.response_read_deadline_route_method = route->method;
        conn.response_read_deadline_state = ResponseReadDeadlineState::Preflight;
        if (http1_pipeline_request_is_current_successor(conn)) {
            // The provisional phase owns no selected route, target, request
            // policy, or transport episode.  Pin only the request generation;
            // JIT publishes the rest after exact request materialisation.
            conn.response_read_deadline_upload.handler_generation =
                conn.http1_pipeline_request_generation;
        }
        conn.response_read_deadline_upload.downstream_close = downstream_close;
        if (range_int{conn.recv_buf.len()}.value() > conn.req_initial_send_len ||
            (profile == ResponseReadDeadlineProfile::HeaderOnlyHead && conn.pipeline_depth == 0 &&
             conn.http1_pipeline_request_generation == 0) ||
            exact_bodyless_get_precise_preflight) {
            auto& proof = conn.response_read_deadline_upload;
            if (!response_read_deadline_route_index(*config, route, &route_index)) {
                loop->close_conn(conn);
                return false;
            }
            proof.handler_generation = conn.handler_gen;
            proof.route_index = route_index;
            proof.route_fn = route->fn;
            // Exact GET cannot prove request-policy materialization until JIT
            // selects ID1. Keep raw identity neutral until that admission. A
            // coalesced GET already has an immutable request/suffix boundary.
            if (!exact_bodyless_get_precise_preflight) {
                proof.raw_header_end = conn.req_header_end;
                proof.raw_total_length = conn.req_header_end;
            }
        }
        if (fixed_upload) {
            auto& proof = conn.response_read_deadline_upload;
            proof.handler_generation = conn.handler_gen;
            proof.raw_header_end = upload_request.header_end;
            proof.raw_content_length = upload_request.content_length;
            proof.raw_total_length = upload_request.total_length;
            proof.route_index = route_index;
            proof.route_fn = route->fn;
        }
        return true;
    }
}

template <typename Loop>
bool prepare_response_read_deadline_preflight(Loop* loop,
                                              Connection& conn,
                                              const RouteEntry* route,
                                              const RouteConfig* config) {
    return prepare_response_read_deadline_preflight_for_mode(
        loop, conn, route, config, ForwardPreflightMode::EagerDirect);
}

template <typename Loop>
void on_request_complete(Loop* loop, Connection& conn, u16 status, i64 resp_size);

template <typename Loop>
void on_response_sent(void* lp, Connection& conn, IoEvent ev);

#if RUT_ENABLE_WEBSOCKET
template <typename Loop>
bool ws_retire_handshake_storage(Loop* loop, Connection& conn) {
    if (conn.ws_handshake_slice.empty()) {
        if (conn.ws_handshake_phase != WsHandshakePhase::None ||
            conn.ws_handshake_offers_len != 0) {
            loop->close_conn(conn);
            return false;
        }
        return true;
    }
    if constexpr (requires(Loop* candidate, SliceSlot& slot) {
                      candidate->free_ws_handshake_slice(slot.take());
                  }) {
        SliceLease slice = conn.ws_handshake_slice.take();
        if (slice) loop->free_ws_handshake_slice(slice.transfer());
        conn.ws_handshake_offers_len = 0;
        conn.ws_handshake_phase = WsHandshakePhase::None;
        return true;
    } else {
        // An owner without its loop's release hook is an invalid runtime shape.
        loop->close_conn(conn);
        return false;
    }
}

template <typename Loop>
bool ws_prepare_handshake_before_forward(Loop* loop, Connection& conn) {
    if (!conn.is_ws_terminate_route) return true;
    if (conn.ws_handshake_phase != WsHandshakePhase::None || !conn.ws_handshake_slice.empty() ||
        conn.ws_handshake_offers_len != 0) {
        loop->close_conn(conn);
        return false;
    }
    if (conn.req_header_end == 0 || conn.req_header_end > conn.recv_buf.len() ||
        range_int{conn.req_header_end}.value() > conn.recv_buf.capacity()) {
        conn.resp_status = 400;
        conn.keep_alive = false;
        format_static_response(conn, 400, false, false, ordinary_local_response_version(conn));
        conn.transition_to_sending(&on_response_sent<Loop>);
        if (!client_send(loop, conn, conn.send_buf.data(), conn.send_buf.len()) && conn.fd >= 0)
            loop->close_conn(conn);
        return false;
    }

    auto reply = [&](u16 status, bool version_required) {
        conn.resp_status = status;
        conn.keep_alive = false;
        if (version_required) {
            static constexpr char kUpgrade[] = "websocket";
            static constexpr char kUpgradeOption[] = "Upgrade";
            static constexpr char kVersion[] = "13";
            const ResponseHeaderKV headers[] = {
                {"Upgrade", 7, kUpgrade, sizeof(kUpgrade) - 1},
                {"Connection", 10, kUpgradeOption, sizeof(kUpgradeOption) - 1},
                {"Sec-WebSocket-Version", 21, kVersion, 2}};
            const char* reason = status_reason(status);
            Http1BufferExtent reason_len;
            decltype(conn.send_buf.len()) reason_bytes = 0;
            if (!reason_len.try_set(reason ? __builtin_strlen(reason) : 0) ||
                !reason_len.to(&reason_bytes) ||
                !format_response_with_body_and_headers(conn,
                                                       status,
                                                       reason,
                                                       reason_bytes,
                                                       headers,
                                                       sizeof(headers) / sizeof(headers[0]),
                                                       false,
                                                       true,
                                                       true,
                                                       false,
                                                       false,
                                                       ordinary_local_response_version(conn))) {
                conn.resp_status = 503;
                format_static_response(
                    conn, 503, false, false, ordinary_local_response_version(conn));
            }
        } else {
            format_static_response(conn,
                                   status,
                                   false,
                                   conn.req_method == std::to_underlying(LogHttpMethod::Head),
                                   ordinary_local_response_version(conn));
        }
        conn.transition_to_sending(&on_response_sent<Loop>);
        if (!client_send(loop, conn, conn.send_buf.data(), conn.send_buf.len()) && conn.fd >= 0)
            loop->close_conn(conn);
    };

    if constexpr (requires(Loop* candidate) {
                      candidate->free_ws_handshake_slice(candidate->alloc_ws_handshake_slice());
                  }) {
        i64 validated_offers_len = 0;
        const WsHandshakeRequestResult validation = ws_prepare_handshake(conn.recv_buf.data(),
                                                                         conn.req_header_end,
                                                                         nullptr,
                                                                         0,
                                                                         &validated_offers_len,
                                                                         conn.ws_subprotocol);
        if (validation != WsHandshakeRequestResult::Ready) {
            switch (validation) {
                case WsHandshakeRequestResult::Ready:
                    break;
                case WsHandshakeRequestResult::BadRequest:
                    reply(400, false);
                    break;
                case WsHandshakeRequestResult::VersionRequired:
                    reply(426, true);
                    break;
                case WsHandshakeRequestResult::InternalError:
                    reply(503, false);
                    break;
            }
            return false;
        }
        SliceLease slice = loop->alloc_ws_handshake_slice();
        if (!slice) {
            reply(503, false);
            return false;
        }
        i64 offers_len = 0;
        const WsHandshakeRequestResult result = ws_prepare_handshake(conn.recv_buf.data(),
                                                                     conn.req_header_end,
                                                                     slice.data(),
                                                                     SlicePool::kSliceSize,
                                                                     &offers_len,
                                                                     conn.ws_subprotocol,
                                                                     &conn.ws_downstream_deflate);
        if (result != WsHandshakeRequestResult::Ready) {
            loop->free_ws_handshake_slice(slice.transfer());
            switch (result) {
                case WsHandshakeRequestResult::Ready:
                    break;
                case WsHandshakeRequestResult::BadRequest:
                    reply(400, false);
                    break;
                case WsHandshakeRequestResult::VersionRequired:
                    reply(426, true);
                    break;
                case WsHandshakeRequestResult::InternalError:
                    reply(503, false);
                    break;
            }
            return false;
        }
        conn.ws_client_header_len = conn.req_header_end;
        if (conn.ws_subprotocol.len.value() != 0) {
            const u32 kOldHeader = conn.req_header_end;
            const i64 new_header_length = ws_restrict_subprotocol(
                conn.recv_slice.data(), kOldHeader, conn.recv_buf.len(), conn.ws_subprotocol);
            decltype(conn.req_header_end) new_header = 0;
            if (new_header_length <= 0 || new_header_length > range_int{kOldHeader}.value() ||
                !range_int{new_header_length}.to(&new_header)) {
                loop->free_ws_handshake_slice(slice.transfer());
                reply(503, false);
                return false;
            }
            const decltype(conn.req_header_end) kNewHeader = new_header;
            const auto removed =
                (range_int{kOldHeader} - range_int{kNewHeader}).max(range_constant<0>());
            conn.req_header_end = kNewHeader;
            conn.recv_buf.set_len((range_int{conn.recv_buf.len()} - removed).value());
            const auto initial = range_int{conn.req_initial_send_len}.max(range_constant<0>());
            conn.req_initial_send_len = (initial - removed).max(range_constant<0>()).value();
        }
        range_int<0, range_constant<SlicePool::kSliceSize>().value() + 1> bounded_offers;
        if (!bounded_offers.try_set(offers_len)) {
            loop->free_ws_handshake_slice(slice.transfer());
            reply(503, false);
            return false;
        }
        conn.ws_handshake_slice.store_into_empty(slice.transfer());
        conn.ws_handshake_offers_len =
            bounded_offers.template to<decltype(conn.ws_handshake_offers_len)>();
        conn.ws_handshake_phase = WsHandshakePhase::Prepared;
        return true;
    } else {
        reply(503, false);
        return false;
    }
}
#endif

// ── JIT handler dispatch ───────────────────────────────────────────
// Route-matched JitHandler action → invoke the compiled handler and
// translate JitDispatchOutcome into event-loop operations (send, forward,
// register timer for resume, or 500). Shared between the initial call
// (on_header_received) and timer-driven resumes.
inline bool deferred_canonical_selection_state_is_neutral(const Connection& conn) {
    return conn.response_read_deadline_owner_is_neutral() && conn.request_policy_id == 0 &&
           !conn.request_policy_body_pending && conn.pending_forward_upstream_id == 0 &&
           conn.pending_forward_request_policy_id == 0 &&
           conn.pending_forward_response_policy_id == 0 &&
           conn.pending_forward_failure_policy_id == 0 &&
           conn.pending_forward_timeout_failure_policy_id == 0 && !conn.target_transform_recorded &&
           !conn.req_path_overridden && conn.req_header_override_count == 0 &&
           !conn.req_header_override_overflow && conn.resp_header_mutation_count == 0 &&
           conn.resp_header_mutation_pending_count == 0 &&
           !conn.resp_header_mutation_pending_overflow && !conn.resp_header_mutation_overflow &&
           !conn.response_mutations_snapshotted && conn.resp_status == 0 &&
           conn.resp_body_mode == BodyMode::None && conn.resp_body_remaining == 0 &&
           conn.resp_body_sent == 0 && conn.send_buf.len() == 0 && conn.send_progress == 0 &&
           !conn.send_armed && conn.on_send == nullptr && conn.upstream_attempts == 0 &&
           conn.upstream_start_us == 0 && !conn.upstream_slot_held &&
           conn.backend_active == nullptr && !conn.upstream_send_armed &&
           !conn.upstream_recv_armed && !conn.request_body_fully_buffered &&
           !conn.request_upload_complete;
}

inline bool deferred_canonical_selection_route_is_valid(const Connection& conn,
                                                        const RouteEntry* route,
                                                        const RouteConfig* config,
                                                        jit::HandlerFn fn) {
    if (route == nullptr || config == nullptr || conn.request_config.config_ptr() != config)
        return false;
    bool owned = false;
    for (u32 i = 0; i < config->route_count; i++) owned = owned || route == &config->routes[i];
    if (!owned || route->action != RouteAction::JitHandler || route->fn == nullptr ||
        route->fn != fn || route->needs_req_body || route->rate_limit.count != 0 ||
        route->throttle_down_bps != 0 || route->request_body_limit != 0 ||
        route->http_cache_ttl != 0 || route->ws_terminate ||
        route->forward_preflight_mode != ForwardPreflightMode::AfterCanonicalSelection ||
        route->preflight_forward_policy_bundle_id == 0 || route->method == kRouteMethodAny ||
        !complete_content_length_route_method_is_admitted(route->method) ||
        !config->policy_bundle_id_is_valid(route->preflight_forward_policy_bundle_id))
        return false;
    const auto& bundle =
        config->policy_bundles[(range_int{route->preflight_forward_policy_bundle_id} -
                                range_constant<1>())
                                   .max(range_constant<0>())
                                   .index()];
    return response_read_timeout_seconds_valid(bundle.response_read_timeout_seconds) &&
           forward_response_buffering_uses_content_length_machinery(bundle.response_buffering);
}

inline bool deferred_request_framing_selection_route_is_valid(const Connection& conn,
                                                              const RouteEntry* route,
                                                              const RouteConfig* config,
                                                              jit::HandlerFn fn) {
    if (route == nullptr || config == nullptr || conn.request_config.config_ptr() != config)
        return false;
    bool owned = false;
    for (u32 i = 0; i < config->route_count; i++) owned = owned || route == &config->routes[i];
    if (!owned || route->action != RouteAction::JitHandler || route->fn == nullptr ||
        route->fn != fn || route->needs_req_body || route->rate_limit.count != 0 ||
        route->throttle_down_bps != 0 || route->request_body_limit != 0 ||
        route->http_cache_ttl != 0 || route->ws_terminate ||
        route->forward_preflight_mode != ForwardPreflightMode::AfterRequestFramingSelection ||
        route->preflight_forward_policy_bundle_id == 0 ||
        (route->method != kRouteMethodHead && route->method != kRouteMethodGet) ||
        !config->policy_bundle_id_is_valid(route->preflight_forward_policy_bundle_id))
        return false;
    const auto& bundle =
        config->policy_bundles[(range_int{route->preflight_forward_policy_bundle_id} -
                                range_constant<1>())
                                   .max(range_constant<0>())
                                   .index()];
    if (!response_read_timeout_seconds_valid(bundle.response_read_timeout_seconds) ||
        !config->response_policy_id_is_valid(bundle.response_policy_id) ||
        !config->failure_policy_id_is_valid(bundle.failure_policy_id) ||
        !config->timeout_failure_policy_id_is_valid(bundle.timeout_failure_policy_id))
        return false;
    if (route->method == kRouteMethodHead &&
        (bundle.response_buffering != ForwardResponseBufferingMode::None ||
         !admitted_fixed_upload_head_timeout_policies_valid(
             config->response_policies[(range_int{bundle.response_policy_id} - range_constant<1>())
                                           .max(range_constant<0>())
                                           .index()],
             config->failure_policies[(range_int{bundle.failure_policy_id} - range_constant<1>())
                                          .max(range_constant<0>())
                                          .index()],
             config->failure_policies[(range_int{bundle.timeout_failure_policy_id} -
                                       range_constant<1>())
                                          .max(range_constant<0>())
                                          .index()])))
        return false;
    if (route->method == kRouteMethodGet &&
        (!forward_response_buffering_uses_content_length_machinery(bundle.response_buffering) ||
         !admitted_complete_content_length_buffering_policies_valid(
             config->response_policies[(range_int{bundle.response_policy_id} - range_constant<1>())
                                           .max(range_constant<0>())
                                           .index()],
             config->failure_policies[(range_int{bundle.failure_policy_id} - range_constant<1>())
                                          .max(range_constant<0>())
                                          .index()],
             config->failure_policies[(range_int{bundle.timeout_failure_policy_id} -
                                       range_constant<1>())
                                          .max(range_constant<0>())
                                          .index()])))
        return false;
    return true;
}

inline bool deferred_request_framing_selection_outcome_is_valid(const Connection& conn,
                                                                const RouteEntry& route,
                                                                const JitDispatchOutcome& outcome) {
    if (outcome.kind != JitDispatchOutcome::Kind::Forward ||
        outcome.policy_bundle_id != route.preflight_forward_policy_bundle_id ||
        (conn.req_method != std::to_underlying(LogHttpMethod::Head) &&
         conn.req_method != std::to_underlying(LogHttpMethod::Get)) ||
        conn.req_malformed || conn.req_client_has_transfer_encoding || conn.req_client_has_te ||
        conn.req_client_has_expect || conn.req_client_has_upgrade_header || conn.req_wants_upgrade)
        return false;
    if (route.method == kRouteMethodHead &&
        conn.req_method != std::to_underlying(LogHttpMethod::Head))
        return false;
    if (route.method == kRouteMethodGet &&
        conn.req_method != std::to_underlying(LogHttpMethod::Get))
        return false;
    const bool has_content_length = conn.req_client_has_content_length;
    if ((has_content_length && conn.req_client_content_length_count != 1) ||
        (!has_content_length &&
         (conn.req_client_content_length_count != 0 || conn.req_content_length != 0)))
        return false;
    const u16 expected_policy =
        route.method == kRouteMethodGet
            ? (has_content_length
                   ? std::to_underlying(RequestPolicyId::Http11FixedStrip)
                   : std::to_underlying(RequestPolicyId::Http11FixedTrimSpPreserveHtab))
            : (has_content_length
                   ? std::to_underlying(RequestPolicyId::Http11FixedStripContentLengthAfterHost)
                   : std::to_underlying(RequestPolicyId::Http11FixedStrip));
    return outcome.request_policy_id == expected_policy;
}

template <typename Loop>
void handle_jit_outcome(Loop* loop,
                        Connection& conn,
                        JitDispatchOutcome outcome,
                        jit::HandlerFn fn,
                        bool keep_alive,
                        const RouteEntry* selected_route = nullptr);

template <typename Loop>
void on_request_policy_body_recvd(void* lp, Connection& conn, IoEvent ev);

// Called from timer.tick when the timer firing was a JIT handler yield
// (conn.pending_handler_fn != nullptr). Re-enters the handler with
// ctx.state = conn.handler_state, then re-dispatches on the outcome.
template <typename Loop>
void resume_jit_handler(Loop* loop, Connection& conn);

// Handle a proxying connection whose upstream deadline expired. Explicit
// timeout policy is selected only in the bounded D2 domain below; policy-free
// requests retain the legacy close-only 504.
template <typename Loop>
void respond_upstream_timeout(Loop* loop, Connection& conn);
template <typename Loop>
void respond_request_body_overflow(Loop* loop, Connection& conn);
template <typename Loop>
void on_body_send_with_early_response(void* lp, Connection& conn, IoEvent ev);
template <typename Loop>
inline bool try_prebuilt_strict_read_timeout(Loop* loop, Connection& conn);

template <typename Loop>
void pipeline_dispatch(Loop* loop, Connection& conn);
template <typename Loop>
void proxy_stream_complete(Loop* loop, Connection& conn);

template <typename Loop>
bool prepare_clean_strict_upstream_retirement(Loop* loop, Connection& conn);

// Client send with @throttle token-bucket accounting. With no per-route throttle
// (bps == 0) this is just loop->submit_send. Otherwise it advances the
// connection's virtual-time bucket `throttle_tat_ns` by len × ns_per_byte
// (anchored to now so an idle bucket doesn't bank credit). The actual pacing
// happens on the proxy *read* side (throttle_pause_before_pump): pacing the
// upstream read lets TCP flow control backpressure the backend, and sending whole
// buffers as produced keeps the downstream path simple and never splits a send.
// Single-writer per shard, so the bucket needs no atomics.
// Advance the @throttle virtual-time bucket by `len` bytes (no-op when the route
// has no throttle). Factored out so the io_uring-TLS proxy path, which encrypts
// directly into tls_out_buf instead of calling client_send, keeps the same
// byte-rate accounting (otherwise watermark backpressure would bound memory but
// not enforce the configured rate).
using ThrottleBytes = range_int<0, __int128_t{UINT32_MAX} + 1>;

[[nodiscard]] inline bool checked_add_u64(u64 a, u64 b, u64* out) {
    return !add_overflow(a, b, out);
}

inline void throttle_advance(Connection& conn, ThrottleBytes len) {
    range_int<1, __int128_t{UINT32_MAX} + 1> rate;
    if (!rate.try_set(conn.throttle_down_bps)) return;
    const u64 kNowNs = monotonic_ns();
    const u64 kBase = (kNowNs > conn.throttle_tat_ns) ? kNowNs : conn.throttle_tat_ns;
    // The bounded byte count keeps the product within i64.
    const i64 delta_ns = len.scaled_by<1'000'000'000>().value() / rate.value();
    u64 next_tat = 0;
    if (!checked_add_u64(kBase, range_int{delta_ns}.max(range_constant<0>()).to_u64(), &next_tat))
        next_tat = UINT64_MAX;
    conn.throttle_tat_ns = next_tat;
}

// True once the whole proxied response body has been read from the upstream
// (Content-Length exhausted / chunked trailer seen). UntilClose ends at EOF, not
// here.
inline bool proxy_body_complete(const Connection& conn) {
    return (conn.resp_body_mode == BodyMode::ContentLength && conn.resp_body_remaining == 0) ||
           (conn.resp_body_mode == BodyMode::Chunked &&
            conn.resp_chunk_parser.state == ChunkedParser::State::Complete);
}

// Drain-side accounting for a parked proxy-body remainder: the io_uring-TLS read
// side parks the unencrypted tail in tls_send_src when tls_fill_output returns
// NeedRoom/NeedRead, and pauses the upstream read. tls_on_out_drain /
// tls_resume_pending_send_recv re-encrypt it; `newly` is the plaintext encrypted
// this pass. Once the whole remainder is in, shift the upstream buffer past it,
// finalize the body state, and either complete-on-drain or resume the read
// (honoring the watermark and @throttle). Defined here (not in tls_iouring.h) so
// it can reach consume_upstream_sent / on_response_body_recvd / the body state;
// forward-declared there. May close the connection — callers must re-check
// tls_active before touching conn again.
template <typename Loop>
void proxy_tls_parked_drained(Loop* loop, Connection& conn, i64 newly) {
    range_int<0, __int128_t{UINT32_MAX} + 1> admitted;
    if (!admitted.try_set(newly) || conn.resp_body_sent < 0 ||
        !try_add_to(&conn.resp_body_sent, admitted.value())) {
        loop->close_conn(conn);
        return;
    }
    throttle_advance(conn, admitted);
    if (conn.tls_send_off < conn.tls_send_len) return;  // remainder still partial
    conn.upstream_send_len = conn.tls_send_len;
    // The multishot recv may have raced more body into upstream_recv_buf behind the
    // parked tail before the pause took effect; consume_upstream_sent returns it.
    const u32 kRemaining = consume_upstream_sent(conn);
    conn.tls_send_src = {};
    conn.tls_send_len = 0;
    conn.tls_send_off = 0;
    if (proxy_body_complete(conn)) {
        conn.resp_fully_buffered = true;  // completes when tls_out_buf drains
        if (!loop->pause_upstream_recv(conn)) loop->close_conn(conn);
        return;
    }
    if (kRemaining > 0) {
        // Bytes already buffered (the multishot raced them in behind the tail).
        // Honor @throttle before replaying them (same as the main read path), so
        // raced body data parks for the byte budget instead of bursting past the
        // configured rate; they stay in upstream_recv_buf and replay on the timer.
        if (throttle_pause_before_pump<Loop>(loop, conn, kRemaining)) return;
        IoEvent synth = {conn.id,
                         detail::checked_io_result(kRemaining),
                         0,
                         0,
                         IoEventType::UpstreamRecv,
                         0,
                         0,
                         conn.upstream_episode};
        on_response_body_recvd<Loop>(loop, conn, synth);
        return;
    }
    // More body expected, buffer drained: honor the high watermark, then @throttle,
    // before re-arming the (paused) upstream read.
    if (range_int{conn.tls_out_buf.len()}.value() >= Loop::kTlsOutHigh) {
        conn.tls_recv_paused_hw = true;  // drain's low-watermark logic re-arms
        observe_iouring_tls_high_water_pause();
        return;
    }
    if (throttle_pause_before_pump<Loop>(loop, conn, 0)) return;
    // Unconditional (see tls_on_out_drain): submit_recv_upstream self-guards the
    // armed/cancel-pending race and only fails on a real add_recv error.
    if (!loop->submit_recv_upstream(conn)) loop->close_conn(conn);
}

template <typename Loop>
[[nodiscard]] bool client_send(Loop* loop,
                               Connection& conn,
                               const u8* buf RUT_ASYNC_RETAINED,
                               i64 len) {
    range_int<0, __int128_t{UINT32_MAX} + 1> admitted;
    if (!admitted.try_set(len)) return false;
    throttle_advance(conn, admitted);
    return loop->submit_send(conn, buf, len);
}

template <typename Loop>
void close_conn_if_live(Loop* loop, Connection& conn) {
    if (conn.fd >= 0) loop->close_conn(conn);
}

template <typename Loop>
void send_terminal_response(Loop* loop, Connection& conn) {
    if (!client_send(loop, conn, conn.send_buf.data(), conn.send_buf.len()))
        close_conn_if_live(loop, conn);
}

// A response has been completely sent on a connection that does not persist.
// Backends whose close() cannot end the stream immediately send the FIN now so
// the server, not the client, closes first (and holds TIME_WAIT), as nginx does.
template <typename Loop>
void close_conn_after_complete_response(Loop* loop, Connection& conn) {
    if constexpr (requires { loop->end_stream_before_close(conn); })
        loop->end_stream_before_close(conn);
    loop->close_conn(conn);
}

template <typename Loop>
bool ws_keep_shutdown_deadline(Loop* loop, Connection& conn);
inline constexpr u32 kWsShutdownDrainTimeoutSeconds = 5;
static_assert(kWsShutdownDrainTimeoutSeconds > 0 &&
              kWsShutdownDrainTimeoutSeconds < TimerWheel::kSlots);

inline u32 ws_shutdown_deadline_remaining(const Connection& conn, TimerWheel::Tick cursor) {
    const u32 kElapsed = TimerWheel::elapsed_ticks(conn.ws_shutdown_started_tick, cursor);
    return TimerWheel::remaining_ticks(kWsShutdownDrainTimeoutSeconds, kElapsed);
}

template <typename Loop>
void ws_arm_throttle_fallback(Loop* loop, Connection& conn) {
    if constexpr (requires { loop->timer.refresh(&conn, 1u); }) {
#if RUT_ENABLE_WEBSOCKET
        if (conn.ws_shutdown_deadline_armed) {
            const u32 kRemaining = ws_shutdown_deadline_remaining(conn, loop->timer.cursor);
            if (kRemaining == 0) {
                loop->close_conn(conn);
                return;
            }
            loop->timer.refresh(&conn, kRemaining < 1u ? kRemaining : 1u);
        } else {
            loop->timer.refresh(&conn, 1u);
        }
#else
        loop->timer.refresh(&conn, 1u);
#endif
    }
}

// @throttle read-side gate for the proxy body pump. Called at each point where
// the proxy would read the next upstream chunk. If the token bucket has run ahead
// of real time (the bytes sent so far "should" take until throttle_tat_ns at the
// configured rate), disarm the upstream recv — so level-triggered epoll readiness
// can't drive the pipeline past the pause — park the connection on the per-shard
// *precise* timer for exactly the deficit, and return true so the caller returns
// without pumping. throttle_resume re-checks and re-arms when the budget recovers.
template <typename Loop>
bool throttle_pause_before_pump(Loop* loop, Connection& conn, u32 pending_remaining) {
    if (conn.throttle_down_bps == 0) return false;
    const u64 kNowNs = monotonic_ns();
    if (conn.throttle_tat_ns <= kNowNs) return false;  // not ahead → budget available
    const u64 kDelayNs =
        wrap_seq<ClockSeqTag>(conn.throttle_tat_ns).distance_since(wrap_seq<ClockSeqTag>(kNowNs));
    conn.throttle_paused = true;
    conn.throttle_pending_len = pending_remaining;  // stash for resume
    if constexpr (requires { loop->pause_upstream_recv(conn); }) {
        // On io_uring the pause is a cancel SQE that can fail to queue under SQ
        // pressure, leaving the multishot recv live. For io_uring TLS that lets the
        // live recv keep encrypting body bytes (a parked tail can even corrupt on
        // overflow), so fail closed like the watermark/body-done pause paths. The
        // plaintext path self-heals (its -ENOBUFS handling pauses on overflow), so
        // leave it unchanged. (epoll's pause can't fail.)
        if (!loop->pause_upstream_recv(conn) && conn.uses_iouring_tls()) {
            loop->close_conn(conn);
            return true;  // caller returns; conn is closed
        }
    }
    // Arm the per-shard precise (sub-second) timer for the exact deficit. If the
    // loop can't (heap full / no support), fall back to the 1-second keepalive
    // wheel — throttle_resume re-checks the budget, so a coarse/early wake is safe.
    bool armed = false;
    if constexpr (requires { loop->arm_throttle_timer(conn, kDelayNs); }) {
        armed = loop->arm_throttle_timer(conn, kDelayNs);
    }
    if (!armed) {
        ws_arm_throttle_fallback(loop, conn);
    }
    return true;
}

// Resume the proxy body pump parked by throttle_pause_before_pump (invoked from
// the per-shard precise timer or the keepalive wheel). Re-check the bucket: if it
// is still ahead of real time (the timer fired early, or a coarse wheel tick), the
// budget hasn't recovered yet — re-park for the remaining deficit. Otherwise
// replay the buffered upstream bytes or re-arm the upstream recv.
template <typename Loop>
void throttle_resume(Loop* loop, Connection& conn) {
#if RUT_ENABLE_WEBSOCKET
    if (conn.ws_shutdown_deadline_armed && !ws_keep_shutdown_deadline(loop, conn)) return;
#endif
    if (conn.throttle_down_bps != 0) {
        const u64 kNowNs = monotonic_ns();
        if (conn.throttle_tat_ns > kNowNs) {
            // Budget not recovered yet — re-park for the remaining deficit.
            const u64 kDelayNs = wrap_seq<ClockSeqTag>(conn.throttle_tat_ns)
                                     .distance_since(wrap_seq<ClockSeqTag>(kNowNs));
            bool armed = false;
            if constexpr (requires { loop->arm_throttle_timer(conn, kDelayNs); }) {
                armed = loop->arm_throttle_timer(conn, kDelayNs);
            }
            if (!armed) {
                ws_arm_throttle_fallback(loop, conn);
            }
            return;  // stay paused
        }
    }
    conn.throttle_paused = false;
    const u32 kRemaining = conn.throttle_pending_len;
    conn.throttle_pending_len = 0;
    if (kRemaining > 0) {
        IoEvent synth = {conn.id,
                         detail::checked_io_result(kRemaining),
                         0,
                         0,
                         IoEventType::UpstreamRecv,
                         0,
                         0,
                         conn.upstream_episode};
#if RUT_ENABLE_WEBSOCKET
        if (conn.is_ws_tunnel) {
            on_ws_upstream_recv<Loop>(static_cast<void*>(loop), conn, synth);
        } else {
            on_response_body_recvd<Loop>(static_cast<void*>(loop), conn, synth);
        }
#else
        on_response_body_recvd<Loop>(static_cast<void*>(loop), conn, synth);
#endif
    } else if (!loop->submit_recv_upstream(conn)) {
        // Deferred re-arm: the low-watermark watermark resume cleared
        // tls_recv_paused_hw and left the retry to throttle_resume.
        // submit_recv_upstream can fail under io_uring SQ pressure; with the
        // watermark flag already gone there is nothing left to retry and no CQE is
        // guaranteed, so fail closed rather than stall the response until timeout.
        loop->close_conn(conn);
    }
}

// Only request-derived CORS sharing fields may be replayed on a public-cache hit.
// Cache policy and response framing mutations must continue to bypass the cache.
inline bool http_cache_cors_mutations_admitted(const Connection& conn) {
    using Mode = Connection::RespHeaderMutationMode;
    if (conn.resp_header_mutation_count > Connection::kMaxRespHeaderMutations ||
        conn.resp_header_mutation_overflow || conn.resp_header_mutation_pending_overflow ||
        conn.resp_header_mutation_pending_count != conn.resp_header_mutation_count ||
        conn.protocol != ConnProtocol::Http11 || conn.response_mutations_snapshotted ||
        conn.upstream_fd >= 0 || conn.upstream_recv_armed || conn.upstream_recv_cancel_inflight ||
        conn.upstream_recv_pause_cancel_pending || conn.upstream_recv_terminal_stale ||
        conn.idle_return_fd >= 0 || conn.upstream_recv_close_quarantine ||
        conn.upstream_recv_pause_rearm_pending || conn.h2_proxy_recv_draining ||
        conn.h2_proxy_synth_quarantined || conn.upstream_send_armed ||
        conn.on_upstream_send != nullptr || conn.req_header_override_overflow)
        return false;
    const auto aliases_buffer = [](Str value, const auto& buffer) {
        if (value.ptr == nullptr || !buffer.valid()) return false;
        const u64 begin = reinterpret_cast<u64>(value.ptr);
        const u64 base = reinterpret_cast<u64>(buffer.data());
        const auto begin_addr = wrap_seq<RingSeqTag>(begin);
        const auto base_addr = wrap_seq<RingSeqTag>(base);
        // Reject even a zero-length view pointing into a buffer we will rewrite.
        if (begin >= base)
            return begin_addr.distance_since(base_addr) <
                   range_int{buffer.capacity()}.max(range_constant<0>()).to_u64();
        return value.len.to_u64() > base_addr.distance_since(begin_addr);
    };
    for (u32 i = 0; i < conn.resp_header_mutation_count; ++i) {
        const auto& m = conn.resp_header_mutations[i];
        if (m.name.ptr == nullptr || (m.value.len.value() != 0 && m.value.ptr == nullptr) ||
            aliases_buffer(m.name, conn.send_buf) || aliases_buffer(m.value, conn.send_buf) ||
            aliases_buffer(m.name, conn.response_header_buf) ||
            aliases_buffer(m.value, conn.response_header_buf) ||
            aliases_buffer(m.name, conn.upstream_recv_buf) ||
            aliases_buffer(m.value, conn.upstream_recv_buf))
            return false;
        const bool vary = http_header_name_eq_ci(m.name.ptr, m.name.len.value(), "vary", 4);
        const bool cors =
            http_header_name_eq_ci(
                m.name.ptr, m.name.len.value(), "access-control-allow-origin", 27) ||
            http_header_name_eq_ci(
                m.name.ptr, m.name.len.value(), "access-control-allow-credentials", 32) ||
            http_header_name_eq_ci(
                m.name.ptr, m.name.len.value(), "access-control-allow-methods", 28) ||
            http_header_name_eq_ci(
                m.name.ptr, m.name.len.value(), "access-control-allow-headers", 28) ||
            http_header_name_eq_ci(m.name.ptr, m.name.len.value(), "access-control-max-age", 22) ||
            http_header_name_eq_ci(
                m.name.ptr, m.name.len.value(), "access-control-expose-headers", 29);
        const bool remove = m.mode == Mode::Remove;
        if (vary && (m.value.ptr == nullptr ||
                     !http_header_name_eq_ci(m.value.ptr, m.value.len.value(), "origin", 6)))
            return false;
        if ((!cors || (m.mode != Mode::Set && !remove)) && !(vary && m.mode == Mode::Add))
            return false;
        if (validate_response_header(m.name.ptr,
                                     m.name.len,
                                     remove ? "" : m.value.ptr,
                                     remove ? StrLength{} : m.value.len) !=
            HttpHeaderValidation::Ok)
            return false;
    }
    return true;
}

inline bool build_h1_forward_response_headers(Connection& conn,
                                              u32 header_len,
                                              bool draining,
                                              bool force_connection_close = false);

// The cache key packs the low 16 route bits above the upstream id.
[[nodiscard]] inline auto packed_cache_route(Http1BufferExtent route, u16 upstream) {
    return (bounded_remainder<65536>(route.to_u64()).scaled_by<65536>() + range_int{upstream})
        .to<decltype(Connection::http_cache_route)>();
}

template <typename Loop>
bool try_http_cache_response(Loop* loop, Connection& conn, u16 upstream) {
    if (!conn.http_cache_ttl) return false;
    // A pinned response-mutation snapshot owns send_buf until the exchange ends,
    // and its length is the send_buf prefix pipeline_stash must append after. The
    // lookup below already reports Bypass here (mutations without CORS admission),
    // but its reset would zero send_buf.len(); reserve_response_mutation_snapshot
    // would then record 0 and a pipelined successor would be stashed at offset 0
    // over the borrowed values. Return before that side effect.
    if (conn.response_mutations_snapshotted) return false;
    conn.send_buf.reset();
    conn.http_cache_route = packed_cache_route(range_int{conn.http_cache_route}, upstream);
    const bool keep_alive = conn.keep_alive && conn.req_keep_alive;
    i64 length = 0;
    const bool replay_mutations =
        conn.resp_header_mutation_count != 0 && http_cache_cors_mutations_admitted(conn);
    const auto result = http_cache_lookup(conn,
                                          conn.recv_buf.data(),
                                          conn.req_header_end,
                                          keep_alive,
                                          conn.send_buf.write_ptr(),
                                          conn.send_buf.write_avail(),
                                          &length,
                                          replay_mutations);
    if (result != HttpCache::Result::Hit && result != HttpCache::Result::OnlyCachedMiss)
        return false;
    conn.keep_alive = keep_alive;
    if (result == HttpCache::Result::OnlyCachedMiss) {
        conn.resp_status = 504;
        format_static_response(conn, 504, conn.keep_alive);
    } else {
        conn.resp_status = 200;
        conn.send_buf.commit(length);
        if (replay_mutations) {
            if (!loop->alloc_upstream_buf(conn) || !loop->alloc_response_header_buf(conn)) {
                loop->close_conn(conn);
                return true;
            }
            conn.upstream_recv_buf.reset();
            if (range_int{conn.upstream_recv_buf.write(conn.send_buf.data(), length)}.value() !=
                length) {
                loop->close_conn(conn);
                return true;
            }
            HttpResponseParser parser;
            ParsedResponse response;
            parser.reset();
            response.reset();
            if (parser.parse(conn.upstream_recv_buf.data(),
                             conn.upstream_recv_buf.len(),
                             &response) != ParseStatus::Complete ||
                !build_h1_forward_response_headers(
                    conn, parser.header_end, loop->is_draining(), false)) {
                loop->close_conn(conn);
                return true;
            }
            const auto header = range_int{parser.header_end};
            Http1BufferExtent cached;
            if (!cached.try_set(length) || cached < header.value()) {
                loop->close_conn(conn);
                return true;
            }
            const auto body_len = (cached - header).max(range_constant<0>());
            conn.send_buf.reset();
            bool complete = false;
            if (conn.send_buf.write(conn.response_header_buf.data(),
                                    conn.response_header_buf.len()) ==
                conn.response_header_buf.len()) {
                range_int<0, UINT32_MAX> start;
                const auto* source = conn.upstream_recv_buf.data();
                const auto* body = start.try_set(header.value()) ? source + start.index()
                                                                 : source + header.index();
                complete = conn.send_buf.write(body, body_len.value()) ==
                           body_len.to<decltype(conn.send_buf.len())>();
            }
            if (!complete) {
                loop->close_conn(conn);
                return true;
            }
            conn.upstream_recv_buf.reset();
        }
    }
    conn.transition_to_sending(&on_response_sent<Loop>);
    send_terminal_response(loop, conn);
    return true;
}

// Release the upstream concurrency slot taken at proxy dispatch, exactly once.
// Called on clean completion (promptly, so keep-alive connections free the slot
// without waiting for close) and from close_conn (the catch-all for failures and
// non-keep-alive completion) — the held flag makes the second call a no-op.
template <typename Loop>
void release_upstream_slot(Loop* loop, Connection& conn) {
    conn.release_backend_active();
    if (!conn.upstream_slot_held) return;
    conn.upstream_slot_held = false;
    if constexpr (requires { loop->upstream_release(conn.upstream_slot_uid); }) {
        loop->upstream_release(conn.upstream_slot_uid);
    }
}

// Release conn.upstream_fd at proxy completion: hand it to the per-shard idle pool
// for reuse when the upstream connection is keep-alive + self-framed (and wasn't
// abandoned on timeout), otherwise close it. Either way conn.upstream_fd ends as -1
// and the fd↔conn routing / armed flags are cleared. The loop's return_idle_upstream
// (epoll today; io_uring via the deferred-drain path) detaches the fd from the I/O
// backend before parking it; loops without that method just close (no reuse).
template <typename Loop>
bool proxy_upstream_reusable(Loop* loop, Connection& conn) {
    // The upstream must have signalled keep-alive + a self-framed body, and the
    // episode must not have been abandoned on timeout.
    if (conn.h1_tls_upstream || !conn.upstream_keep_alive || conn.upstream_abandoned) return false;
    // The client→upstream upload must have been fully DELIVERED. A failed body
    // write (initial forward or a streamed chunk) leaves the backend mid-read of a
    // truncated request even though the body counters below may read "complete"
    // (they advance before the send is submitted) — pooling such a socket would let
    // the next request's bytes be parsed as the unfinished body. See
    // upstream_request_incomplete.
    if (conn.upstream_request_incomplete) return false;
    // The client→upstream request upload must have finished. An early upstream
    // response (e.g. a 413 before the POST body drained) stops forwarding the body,
    // leaving the backend still reading the previous request — a pooled fd would
    // then have the next request's bytes parsed as that leftover body.
    if ((conn.req_body_mode == BodyMode::ContentLength && conn.req_body_remaining > 0) ||
        (conn.req_body_mode == BodyMode::Chunked &&
         conn.req_chunk_parser.state != ChunkedParser::State::Complete))
        return false;
    // The request must have run on the still-current config. A hot reload can
    // repoint this (upstream_idx, backend_idx) to a different backend while the
    // request is in flight; poll_command's drain only flushes sockets idle at the
    // swap instant, so an in-flight old-config request completing afterward must not
    // park its fd under the now-reused numeric key.
    if constexpr (requires { loop->config_ptr; }) {
        const RouteConfig* kCur = pinned_config_ptr(loop->config_ptr);
        if (conn.request_config.config_ptr() != kCur) return false;
    }
    return true;
}

// Shared upstream teardown hook. Epoll owns the synchronous DEL/map/send-state
// detach and strict episode retirement; io_uring, legacy, and test loops retain
// their existing close/accounting behavior through the fallback below.
template <typename Loop>
bool detach_upstream_close(Loop* loop, Connection& conn) {
    if constexpr (requires { loop->disarm_response_body_idle(conn); })
        loop->disarm_response_body_idle(conn);
    conn.release_backend_active();
    if (conn.h1_tls_upstream) {
        h1_tls_detach(loop, conn);
        return true;
    }
    if constexpr (requires { loop->detach_upstream_close(conn); }) {
        return loop->detach_upstream_close(conn);
    } else {
        if (conn.upstream_fd >= 0) {
            ::close(conn.upstream_fd);
            conn.upstream_fd = -1;
        }
        loop->clear_upstream_fd(conn.id);
        conn.upstream_recv_armed = false;
        conn.upstream_send_armed = false;
        return true;
    }
}

// Close-only fallback for malformed response paths that can run while an
// asynchronous upstream recv is still armed. Epoll has synchronous ownership
// and must use its full detach/retire hook; io_uring, legacy, and mock loops
// retain the fd/armed state until their normal close/cancel accounting drains.
template <typename Loop>
bool detach_upstream_close_only(Loop* loop, Connection& conn) {
    conn.release_backend_active();
    if (conn.h1_tls_upstream) {
        h1_tls_detach(loop, conn);
        return true;
    }
    if constexpr (requires { loop->detach_upstream_close(conn); }) {
        return loop->detach_upstream_close(conn);
    } else {
        if (conn.upstream_fd >= 0) {
            ::close(conn.upstream_fd);
            conn.upstream_fd = -1;
        }
        return true;
    }
}

template <typename Loop>
void release_upstream_conn(Loop* loop, Connection& conn) {
    if (conn.h1_tls_upstream) {
        h1_tls_detach(loop, conn);
        return;
    }
    if (conn.upstream_fd >= 0 && proxy_upstream_reusable(loop, conn)) {
        if constexpr (requires {
                          loop->return_idle_upstream(
                              conn, conn.upstream_idx, conn.upstream_backend_idx);
                      }) {
            loop->return_idle_upstream(conn, conn.upstream_idx, conn.upstream_backend_idx);
            if (conn.upstream_fd < 0) return;  // parked (or closed) + cleared by the loop
        }
    }
    // io_uring: a still-armed recv must be quarantined, not just orphaned by close().
    if constexpr (requires { loop->close_released_upstream(conn); }) {
        loop->close_released_upstream(conn);
        return;
    }
    detach_upstream_close(loop, conn);
}

// Body-state half of resendability: the request body must be fully delivered and
// nothing may have begun streaming (once a body byte streams, recv_buf is reset +
// refilled with chunks, so the original headers+body are gone). Shared by both
// resendability predicates below.
inline bool request_body_replayable(const Connection& conn) {
    if (conn.req_body_streamed) return false;
    if (conn.req_body_mode == BodyMode::ContentLength && conn.req_body_remaining > 0) return false;
    if (conn.req_body_mode == BodyMode::Chunked &&
        conn.req_chunk_parser.state != ChunkedParser::State::Complete)
        return false;
    return true;
}

// True iff the COMPLETE original request is still byte-for-byte at the front of
// recv_buf. recv_buf may also contain pipelined surplus after that prefix; the
// retry snapshot copies only the first req_initial_send_len bytes, while
// pipeline_stash keeps the surplus separately in send_buf after the snapshot.
inline bool request_resendable_from_recv_buf(const Connection& conn) {
    if (!request_body_replayable(conn)) return false;
    return conn.req_initial_send_len > 0 &&
           range_int{conn.recv_buf.len()}.value() >= conn.req_initial_send_len;
}

// True iff a reused-socket retry can re-send the COMPLETE original request. There
// are two replay sources, checked in order:
//   1. retry_req_send_len > 0 — the request was snapshotted into send_buf at
//      request-sent (after recv_buf was reset). This is the post-send dead-socket
//      site (on_upstream_response); recv_buf may now hold a pipelined next request,
//      which is preserved while the snapshot is replayed from send_buf.
//   2. recv_buf still has the request as its prefix — the pre-reset sites (failed
//      send / EOF before the send completed), where no snapshot was taken yet.
//      Any surplus bytes are pipelined next-request data and are preserved by the
//      normal stash path after the retry send succeeds.
// Used to gate BOTH reused-socket retry sites so they cannot drift.
inline bool request_fully_resendable(const Connection& conn) {
    if (!request_body_replayable(conn)) return false;
    if (conn.retry_req_send_len > 0) return conn.retry_req_snapshot_replayable;
    return conn.req_initial_send_len > 0 &&
           range_int{conn.recv_buf.len()}.value() >= conn.req_initial_send_len;
}

// A reused (pooled) upstream socket failed before any response byte — the backend
// closed it between take_idle's liveness probe and our request. Fall back to a
// fresh connect + resend, but ONLY for idempotent methods: a non-idempotent
// request could have been received by the backend before the reset, so resending
// risks executing it twice. Returns true (a fresh connect was started → caller
// returns) or false (caller runs its normal failure handling, e.g. 502/close).
// One-shot: clears upstream_reused so a fresh-connect failure isn't retried again.
// The connection wheel is owned by this exact TCP attempt until its completion.
// Other I/O must not refresh it; expiration follows the existing timeout teardown.
template <typename Loop>
void arm_connect_timeout(Loop* loop, Connection& conn, const UpstreamTarget& target) {
    if constexpr (requires { Loop::kSupportsConnectTimeout; }) {
        if (target.connect_timeout_seconds != 0 && !target.http2 &&
            conn.protocol == ConnProtocol::Http11 && !conn.tls_active && !conn.is_health_probe &&
            conn.state == ConnState::Proxying &&
            conn.on_upstream_send == &on_upstream_connected<Loop> &&
            conn.response_read_deadline_state == ResponseReadDeadlineState::None &&
            !conn.failure_policy_suppress_body && conn.timeout_failure_policy_id == 0) {
            conn.connect_timeout_episode = conn.upstream_episode;
            loop->timer.refresh(&conn, target.connect_timeout_seconds);
        }
    }
}

template <typename Loop>
bool retry_reused_upstream(Loop* loop, Connection& conn) {
    detail::BackendSlot reused_slot;
    if (!conn.upstream_reused || !reused_slot.try_set(conn.upstream_backend_idx)) return false;
    if (conn.request_config.config_ptr() &&
        conn.upstream_idx < conn.request_config.config_ptr()->upstream_count) {
        const auto& target = conn.request_config.config_ptr()->upstreams[conn.upstream_idx];
        const u64 now = monotonic_us();
        if ((target.minimum_healthy_weight_percent != 0 || target.hc_require_initial_success ||
             target.failover_mask != 0) &&
            !current_health_generation(loop, conn.request_config.config_ptr()))
            return false;
        if (target.hc_require_initial_success &&
            (conn.upstream_backend_idx >= target.addr_count ||
             !backend_initially_ready(target, conn.upstream_idx, conn.upstream_backend_idx)))
            return false;
        if ((target.minimum_healthy_weight_percent != 0 || target.failover_mask != 0) &&
            (conn.upstream_backend_idx >= target.addr_count ||
             !upstream_capacity_available(target, conn.upstream_idx, now) ||
             target.weights[conn.upstream_backend_idx] == 0 ||
             backend_ejected(conn.upstream_idx, conn.upstream_backend_idx, now) ||
             (target.failover_mask != 0 && (failover_eligible(target, conn.upstream_idx, now) &
                                            detail::backend_bit(reused_slot)) == 0)))
            return false;
    }
    // Paired strict HEAD failures are a one-shot connect-establishment
    // contract; never replay a request from a pooled socket under that policy.
    if (conn.failure_policy_suppress_body ||
        conn.response_read_deadline_state != ResponseReadDeadlineState::None) {
        conn.upstream_reused = false;
        return false;
    }
    conn.upstream_reused = false;
    // An upgrade request (WebSocket/HTTP Upgrade) is a GET but can open backend
    // session state, so replaying it could create a duplicate session — never retry.
    if (conn.req_wants_upgrade) return false;
    const u8 m = conn.req_method;
    const bool kIdempotent = m == std::to_underlying(LogHttpMethod::Get) ||
                             m == std::to_underlying(LogHttpMethod::Head) ||
                             m == std::to_underlying(LogHttpMethod::Put) ||
                             m == std::to_underlying(LogHttpMethod::Delete) ||
                             m == std::to_underlying(LogHttpMethod::Options) ||
                             m == std::to_underlying(LogHttpMethod::Trace);
    if (!kIdempotent) return false;
    // The full request must still be resendable from recv_buf: a body upload that
    // began streaming has already overwritten recv_buf with body chunks, so
    // reconnecting would resend a truncated/garbage request (bodyless idempotent
    // methods and fully-buffered-unsent bodies stay retryable). This same gate runs
    // at every retry site, so a partially-or-fully-streamed body is never replayed.
    if (!request_fully_resendable(conn)) return false;
    // A retry re-sends the request from scratch, so any prior failed-send marker
    // from this episode is stale; the fresh attempt decides delivery anew.
    conn.upstream_request_incomplete = false;
    conn.request_upload_complete = false;
    const RouteConfig* cfg = conn.request_config.config_ptr();
    if (!cfg) return false;
    const auto& target = cfg->upstreams[conn.upstream_idx];
    if (conn.upstream_backend_idx >= target.addr_count) return false;

    if (conn.response_header_timeout_armed) {
        conn.response_header_timeout_armed = false;
        if constexpr (requires { loop->timer.refresh(&conn, loop->upstream_timeout); })
            loop->timer.refresh(&conn, loop->upstream_timeout);
    }
    detach_upstream_close(loop, conn);
    // Clear any epoll partial-send bookkeeping for the dead fd before reconnecting:
    // a request send parked on EPOLLOUT leaves upstream_send_state set, which the
    // fresh connect's EPOLLOUT would otherwise resume / misread as the connect
    // result (the swapped on_upstream_connected slot). io_uring has no such state
    // — its retry is gated on upstream_send_armed instead.
    if constexpr (requires { loop->clear_upstream_send_state(conn.id); })
        loop->clear_upstream_send_state(conn.id);
    conn.upstream_recv_buf.reset();
    const i32 fd = UpstreamPool::create_socket();
    if (fd < 0) return false;
    conn.upstream_fd = fd;
    conn.upstream_completed_requests = 0;
    conn.upstream_start_us = monotonic_us();
    // This is recovery from a dead pooled transport, not endpoint failover:
    // reconnect to the endpoint whose idle socket died. Keep its attempted bit
    // so a failure of this fresh connect advances past it via the normal retry.
    conn.upstream_attempted_backends |= detail::backend_bit(reused_slot);
    hold_backend_active(conn);
    conn.set_slots(nullptr, nullptr, nullptr, &on_upstream_connected<Loop>);
    if (!loop->submit_connect(conn,
                              &target.addrs[conn.upstream_backend_idx],
                              sizeof(target.addrs[conn.upstream_backend_idx]))) {
        detach_upstream_close(loop, conn);
        return false;
    }
    arm_connect_timeout(loop, conn, target);
    return true;
}

template <typename Loop>
void handle_early_upstream_recv(Loop* loop, Connection& conn, IoEvent ev, bool send_in_flight);

[[nodiscard]] inline u32 request_completion_duration_us(u64 now_us,
                                                        u64 start_us,
                                                        bool owns_completion) {
    if (!owns_completion) return 0;
    u64 duration_us = 0;
    if (sub_overflow(now_us, start_us, &duration_us)) return 0;
    range_int<0, __int128_t{UINT32_MAX} + 1> bounded;
    if (!bounded.try_set(duration_us)) return UINT32_MAX;
    return bounded.to<unsigned>();
}

template <typename Loop>
void on_request_complete(Loop* loop, Connection& conn, u16 status, i64 resp_size) {
#if RUT_ENABLE_WEBSOCKET
    // The handshake owner is needed through the response decision. Every ordinary
    // response completion (including a non-101 response) retires it here before
    // a keep-alive request can begin.
    if (!ws_retire_handshake_storage(loop, conn)) return;
#endif
    const bool kOwnsRequestCompletion = conn.req_start_us != 0;
    const u32 kDurationUs =
        request_completion_duration_us(monotonic_us(), conn.req_start_us, kOwnsRequestCompletion);

    // Clear req_start_us so close_conn_impl knows no request is in flight.
    conn.req_start_us = 0;
    if (kOwnsRequestCompletion) conn.record_downstream_request_completion();

    if (loop->metrics) {
        loop->metrics->on_request_complete(kDurationUs);
    }

    constexpr auto kMaxRecordedBytes = range_constant<UINT32_MAX>();
    const auto kResponseBytes = range_int{resp_size}.max(range_constant<0>());
    const bool legacy_access_log_enabled = loop->access_log != nullptr;
    const bool live_access_log_enabled = loop->live_access_log != nullptr;
    if (legacy_access_log_enabled && live_access_log_enabled) {
        loop->live_access_log->fail_protocol(EINVAL);
    } else if (legacy_access_log_enabled || live_access_log_enabled) {
        AccessLogEntry entry{};
        entry.timestamp_us = realtime_us();
        entry.duration_us = kDurationUs;
        entry.status = status;
        entry.method = conn.req_method;
        entry.shard_id = conn.shard_id;
        entry.resp_size = kResponseBytes.min(kMaxRecordedBytes).to<AccessLogEntry::Bytes>();
        entry.req_size = range_int{conn.downstream_req_size}
                             .max(range_constant<0>())
                             .min(kMaxRecordedBytes)
                             .to<AccessLogEntry::Bytes>();
        entry.addr = conn.peer_addr;
        entry.upstream_us = conn.upstream_us;
        // Every access-enabled production entry uses an explicit state. A snapshot must belong
        // to this exact metadata episode; stale, poisoned, or internally inconsistent metadata
        // fails closed instead of falling back to the bounded legacy req_path copy.
        entry.target_state = AccessLogTargetState::Invalid;
        const AccessLogTargetSnapshot& snapshot = conn.access_log_target_snapshot;
        if (snapshot.episode != 0 && snapshot.episode == conn.req_metadata_episode) {
            switch (snapshot.target_state) {
                case AccessLogTargetState::Complete:
                    if (snapshot.target_length != 0 &&
                        snapshot.target_length <= kAccessLogCompleteTargetMax &&
                        snapshot.path[0] == '/') {
                        const i64 target_len = range_int{snapshot.target_length}.value();
                        for (i64 i = 0; i < target_len; i++) entry.path[i] = snapshot.path[i];
                        entry.target_length = snapshot.target_length;
                        entry.target_state = AccessLogTargetState::Complete;
                    }
                    break;
                case AccessLogTargetState::OverLimit:
                    if (snapshot.target_length > kAccessLogCompleteTargetMax &&
                        snapshot.target_length <= kAccessLogObservedStrictH1TargetMax) {
                        entry.target_length = snapshot.target_length;
                        entry.target_state = AccessLogTargetState::OverLimit;
                    }
                    break;
                case AccessLogTargetState::Unavailable:
                    if (snapshot.target_length == 0)
                        entry.target_state = AccessLogTargetState::Unavailable;
                    break;
                case AccessLogTargetState::Invalid:
                case AccessLogTargetState::LegacyNullTerminated:
                default:
                    break;
            }
        }
        constexpr i64 kUpstreamLen = sizeof(entry.upstream);
        for (i64 i = 0; i < kUpstreamLen; i++) {
            entry.upstream[i] = conn.upstream_name[i];
            if (conn.upstream_name[i] == '\0') break;
        }
        if (live_access_log_enabled) {
            if (loop->live_access_log->captures_downstream_host()) {
                AccessLogDownstreamHostRecord host_record{};
                canonicalize_access_log_downstream_host_record(
                    conn.access_log_downstream_host_snapshot,
                    conn.req_metadata_episode,
                    host_record);
                loop->live_access_log->publish_host(entry, host_record);
            } else {
                loop->live_access_log->publish(entry);
            }
        } else
            loop->access_log->push(entry);
    }
    // Every completion consumes the episode-owned snapshot, including when logging was disabled
    // after request-start capture or the ring is full. A later duplicate completion can therefore
    // publish only an explicit Invalid record, never the old target.
    conn.clear_access_log_target_snapshot();
    clear_access_log_downstream_host_snapshot(conn.access_log_downstream_host_snapshot);

    if (loop->capture_ring && conn.capture_header_len > 0) {
        const auto* slice = loop->capture_slice(conn);
        if (!slice || range_int{conn.capture_header_len}.value() > CaptureSlice::kSize) return;
        CaptureEntry* cap_entry = nullptr;
        u32 expected_wp = 0;
        if (!loop->capture_ring->begin_push(&cap_entry, &expected_wp)) {
            return;
        }
        auto* cap = cap_entry;
        __builtin_memset(cap, 0, sizeof(*cap));
        cap->timestamp_us = realtime_us();
        cap->req_content_length = range_int{conn.req_content_length}
                                      .max(range_constant<0>())
                                      .min(kMaxRecordedBytes)
                                      .to<CaptureEntry::ContentLength>();
        cap->resp_content_length =
            kResponseBytes.min(kMaxRecordedBytes).to<CaptureEntry::ContentLength>();
        cap->resp_status = status;
        cap->raw_header_len = conn.capture_header_len;
        cap->peer_port = conn.peer_port;
        cap->method = conn.req_method;
        cap->shard_id = conn.shard_id;
        cap->flags =
            (conn.capture_header_len == CaptureEntry::kMaxHeaderLen) ? kCaptureFlagTruncated : 0;
        constexpr i64 kCopyLen = sizeof(conn.upstream_name) < sizeof(cap->upstream_name)
                                     ? sizeof(conn.upstream_name)
                                     : sizeof(cap->upstream_name);
        for (i64 i = 0; i < kCopyLen; i++) {
            cap->upstream_name[i] = conn.upstream_name[i];
            if (conn.upstream_name[i] == '\0') break;
        }
        __builtin_memcpy(cap->raw_headers, slice->data, conn.capture_header_len);
        loop->capture_ring->commit_push(expected_wp);
    }
}

// Every owner the previous request in a pipelined burst held has retired:
// its accounting, send, response-deadline, prebuilt-response, boundary and
// upstream transport owners are neutral, exactly as when a keep-alive
// connection re-arms Recv for a fresh request.
inline bool http1_pipeline_predecessor_owners_are_settled(const Connection& conn) {
    return conn.req_start_us == 0 && !conn.epoch_held && conn.send_progress == 0 &&
           !conn.send_armed && conn.on_send == nullptr &&
           conn.response_read_deadline_owner_is_neutral() && conn.http1_prebuilt_wait == 0 &&
           conn.http1_prebuilt_disposition == Http1RequestBufferDisposition::None &&
           conn.http1_prebuilt_request_prefix_len == 0 &&
           conn.http1_prebuilt_response_proof_is_neutral() && !conn.http1_boundary_deferred &&
           !conn.http1_boundary_ready && conn.http1_boundary_successor_episode == 0 &&
           !conn.upstream_episode_quarantined && http1_pipeline_successor_tombstone_is_safe(conn) &&
           http1_pipeline_successor_upstream_owners_are_neutral(conn);
}

template <typename Loop>
void pipeline_dispatch(Loop* loop, Connection& conn) {
    // Snapshot before transition_to_reading_header clears the previous callback
    // slots. The remaining ledgers are checked again by the selector-time
    // predicate after a complete successor parse; fragmented reparses retain
    // this bit until that point.
    conn.http1_pipeline_boundary_owners_settled =
        conn.pipeline_depth >= 1 && http1_pipeline_predecessor_owners_are_settled(conn);
    conn.transition_to_reading_header(&on_header_received<Loop>);
    // Refresh keepalive timer — synthetic dispatch skips the normal
    // EventLoop::dispatch() which calls timer.refresh().
    loop->timer.refresh(&conn, loop->keepalive_timeout);
    const IoEvent kSynth = {
        conn.id, detail::checked_io_result(conn.recv_buf.len()), 0, 0, IoEventType::Recv, 0};
    on_header_received<Loop>(static_cast<void*>(loop), conn, kSynth);
}

namespace detail {
[[nodiscard]] inline bool header_ows(u8 c) {
    return c == ' ' || c == '\t';
}

[[nodiscard]] inline Http1BufferExtent trim_header_end(const u8* data,
                                                       Http1BufferExtent start,
                                                       Http1BufferExtent end) {
    while (end > start.value()) {
        const auto last = (end - range_constant<1>()).max(range_constant<0>());
        if (!header_ows(data[last.index()])) break;
        end = last;
    }
    return end;
}

template <typename Predicate>
[[nodiscard]] inline Http1BufferExtent scan_header_prefix(const u8* data,
                                                          Http1BufferExtent start,
                                                          Http1BufferExtent end,
                                                          Predicate predicate) {
    if (start >= end.value()) return start;
    range_int<0, UINT32_MAX> slot;
    if (!slot.try_set(start.value())) RUT_TRAP("forward header cursor at terminal endpoint");
    const auto* cursor = data + slot.index();
    const auto* limit = data + end.index();
    while (cursor != limit && predicate(*cursor)) ++cursor;
    if (!start.try_set(cursor - data)) RUT_TRAP("forward header cursor outside scan extent");
    return start;
}

[[nodiscard]] inline Http1BufferExtent find_header_byte(const u8* data,
                                                        Http1BufferExtent start,
                                                        Http1BufferExtent end,
                                                        u8 byte) {
    if (start >= end.value()) return start;
    range_int<0, UINT32_MAX> slot;
    if (!slot.try_set(start.value())) RUT_TRAP("forward header cursor at terminal endpoint");
    const auto count = end - start;
    const auto* found = reinterpret_cast<const u8*>(
        __builtin_memchr(data + slot.index(), byte, count.max(range_constant<0>()).to_u64()));
    if (found == nullptr) return end;
    if (!start.try_set(found - data)) RUT_TRAP("forward header delimiter outside scan extent");
    return start;
}

[[nodiscard]] inline u8 raw_header_byte(const u8* data, Http1BufferExtent position) {
    range_int<0, UINT32_MAX> index;
    if (!index.try_set(position.value())) RUT_TRAP("raw HTTP header cursor at terminal endpoint");
    return data[index.index()];
}
}  // namespace detail

// Parse-error framing admission needs a raw field-name witness because the
// semantic parser can stop before visiting Transfer-Encoding (or before it
// records a malformed Content-Length). CR and LF are cold-path boundary
// witnesses so malformed line endings cannot hide a later TE field; this does
// not accept those line endings. The scan is restricted to the first complete
// HTTP/1 header block; body and pipelined successor bytes are never considered.
// Empty malformed segments are skipped so only the header bound ends the scan.
// Successful parses keep using ParsedRequest's classification. The parse-error
// path also rejects a leading line break after optional OWS because its
// request-line boundary cannot be trusted.
inline bool http1_raw_header_has_leading_line_break_prefix(const u8* data, u32 header_end) {
    if (data == nullptr || header_end == 0) return false;

    const auto end = range_int{header_end};
    const auto position =
        detail::scan_header_prefix(data, Http1BufferExtent{}, end, detail::header_ows);
    if (position == end.value()) return false;
    const u8 byte = detail::raw_header_byte(data, position);
    return byte == '\r' || byte == '\n';
}

inline bool http1_raw_header_has_transfer_encoding(const u8* data, u32 header_end) {
    if (data == nullptr || header_end < 4u) return false;

    const auto end = range_int{header_end};
    constexpr auto one = range_constant<1>();
    Http1BufferExtent pos;
    bool request_line = true;
    while (pos < end.value()) {
        const auto start = pos;
        pos = detail::scan_header_prefix(
            data, start, end, [](u8 byte) { return byte != '\r' && byte != '\n'; });
        if (pos == end.value()) return false;
        const auto delimiter = detail::raw_header_byte(data, pos);

        if (!request_line) {
            const auto name = detail::scan_header_prefix(data, start, pos, detail::header_ows);
            const auto colon = detail::find_header_byte(data, name, pos, ':');
            if (colon < pos.value() && detail::trim_header_end(data, name, colon) - name == 17 &&
                http_header_name_eq_ci(
                    reinterpret_cast<const char*>(
                        data + name.min(range_constant<UINT32_MAX - 1>()).index()),
                    17,
                    "transfer-encoding",
                    17))
                return true;
        }

        request_line = false;
        const bool cr = delimiter == '\r';
        pos = (pos + one).min(end);
        if (cr && pos < end.value() && detail::raw_header_byte(data, pos) == '\n')
            pos = (pos + one).min(end);
    }
    return false;
}

template <typename Loop>
void on_header_received(void* lp, Connection& conn, IoEvent ev) {
    auto* loop = static_cast<Loop*>(lp);
    // Slot: on_recv. dispatch_event guarantees ev.type == Recv.
    conn.send_progress = 0;
    if (conn.pipeline_depth == 0) conn.http1_pipeline_boundary_owners_settled = false;

    if (ev.result <= 0) {
        loop->close_conn(conn);
        return;
    }

    // HTTP/2 entry: either ALPN negotiated h2 (TLS), or the cleartext h2c
    // connection preface appears on the wire. A real HTTP/1 request never
    // starts with the preface ("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"), so the
    // prefix check can't misfire on HTTP/1 traffic.
    if (conn.protocol == ConnProtocol::Http2) {
        enter_h2<Loop>(loop, conn, ev);
        return;
    }
    if (!conn.tls_active && conn.pipeline_depth == 0) {
        const ParseStatus kPf = match_client_preface(conn.recv_buf.data(), conn.recv_buf.len());
        if (kPf == ParseStatus::Complete) {
            conn.protocol = ConnProtocol::Http2;
            enter_h2<Loop>(loop, conn, ev);
            return;
        }
        if (kPf == ParseStatus::Incomplete) {
            // A strict prefix of the preface so far — wait for the full 24 bytes
            // before committing to h2c.
            conn.transition_to_reading_header(&on_header_received<Loop>);
            loop->submit_recv(conn);
            return;
        }
    }

    // NOTE: recv_buf is NOT reset here — proxy flow needs recv_buf.data()
    // for upstream forwarding. Reset happens in on_response_sent / on_proxy_response_sent
    // when the cycle completes and we're about to read the next request.

    // A pipeline token belongs only to a request proven complete by this
    // invocation.  Clear it before every parse/re-entry decision so a stale
    // depth-1 token cannot survive fragmented depth>1 reassembly or malformed
    // input.
    conn.http1_pipeline_request_generation = 0;
    bool complete_pipeline_request = false;

    // Admission is shared by initial and pipelined HTTP/1 requests. No request
    // metadata, accounting, generation, route, policy or handler effect may
    // occur until the accumulated receive buffer contains a complete header.
    HttpParser pre_parser;
    ParsedRequest pre_req;
    pre_parser.reset();
    const ParseStatus pre_status =
        pre_parser.parse(conn.recv_buf.data(), conn.recv_buf.len(), &pre_req);
    const i64 scanned_header_end =
        pre_parser.header_end != 0 ? pre_parser.header_end
        : pre_status == ParseStatus::Error
            ? simd::find_header_end(
                  conn.recv_buf.data(), range_int{conn.recv_buf.len()}, range_constant<0>())
            : 0;
    range_int<0, __int128_t{UINT32_MAX} + 1> bounded_header_end;
    if (!bounded_header_end.try_set(scanned_header_end)) {
        loop->close_conn(conn);
        return;
    }
    const auto raw_header_end = bounded_header_end.to<decltype(pre_parser.header_end)>();
    const bool raw_header_complete = raw_header_end != 0;
    if (pre_status == ParseStatus::Incomplete ||
        (pre_status == ParseStatus::Error && !raw_header_complete)) {
        // Keep pipeline_depth unchanged so fragmented successors retain their
        // generation boundary. Initial requests likewise retain every byte.
        // Parse errors also wait for the complete header before entering the
        // legacy fallback. A full buffer cannot make progress and must not
        // spin. This preserves the old no-TE malformed-request behavior once
        // the delimiter arrives while preventing a partial framing field from
        // reaching routing before its later TE field can be witnessed.
        conn.transition_to_reading_header(&on_header_received<Loop>);
        if (conn.recv_buf.write_avail() == 0 || !loop->submit_recv(conn)) loop->close_conn(conn);
        return;
    }
    LiveHandlerGeneration next_generation;
    if (!try_next_handler_generation(range_int{conn.handler_gen}, next_generation)) {
        loop->close_conn(conn);
        return;
    }
    complete_pipeline_request = conn.pipeline_depth > 0 && pre_status == ParseStatus::Complete;
    const bool reject_untrusted_request_framing =
        pre_status == ParseStatus::Error
            ? http1_raw_header_has_leading_line_break_prefix(conn.recv_buf.data(),
                                                             raw_header_end) ||
                  http1_raw_header_has_transfer_encoding(conn.recv_buf.data(), raw_header_end)
            : raw_header_complete && pre_req.transfer_encoding != RequestTransferEncoding::None &&
                  pre_req.transfer_encoding != RequestTransferEncoding::Unparsed &&
                  (pre_req.transfer_encoding == RequestTransferEncoding::Unsupported ||
                   pre_req.has_content_length || pre_req.version != HttpVersion::Http11);

    conn.clear_response_accounting();
    capture_request_metadata(conn);
    if ((loop->access_log != nullptr) != (loop->live_access_log != nullptr))
        conn.capture_access_log_target_snapshot(loop->access_log && loop->access_log->path_only);
    if (loop->live_access_log != nullptr && loop->live_access_log->captures_downstream_host()) {
        capture_access_log_downstream_host_snapshot(conn.access_log_downstream_host_snapshot,
                                                    conn.req_metadata_episode,
                                                    pre_req,
                                                    conn.recv_buf.data(),
                                                    conn.recv_buf.len(),
                                                    pre_parser.header_end,
                                                    pre_status == ParseStatus::Complete);
    }

    // Tag the request with a fresh generation so the yield-heap stale
    // filter can reliably reject entries left by a close+reuse even if
    // the new request's req_start_us lands in the same microsecond.
    if (auto* passwords = request_password_gateway(loop)) passwords->cancel(conn.id);
    conn.handler_gen = next_generation.to<decltype(conn.handler_gen)>();
    // A depth-1 successor with no bytes behind it keeps the dedicated
    // generation-token path. A successor the token path cannot carry -- one
    // with its own pipelined suffix, or one past depth 1 -- is re-based once
    // its predecessor has retired every owner: it is then indistinguishable
    // from a fresh keep-alive request whose bytes arrived early, so it runs at
    // depth 0 and its suffix coalesces behind it. The burst advances one
    // settled boundary at a time with no depth limit.
    const bool successor_has_suffix =
        conn.req_initial_send_len > 0 && !conn.req_malformed &&
        range_int{conn.recv_buf.len()}.value() > conn.req_initial_send_len;
    // TLS has no depth-1 token path at all, so a settled TLS successor always
    // re-bases.
    if (complete_pipeline_request &&
        (successor_has_suffix || conn.pipeline_depth >= 2 || conn.tls_active) &&
        conn.http1_pipeline_boundary_owners_settled &&
        http1_pipeline_predecessor_owners_are_settled(conn)) {
        conn.pipeline_depth = 0;
        conn.http1_pipeline_boundary_owners_settled = false;
    } else if (conn.pipeline_depth == 1 && complete_pipeline_request && conn.handler_gen != 0 &&
               conn.req_strict_h1_complete && !conn.req_malformed) {
        conn.http1_pipeline_request_generation = conn.handler_gen;
    }
    conn.forward_load_balance = {};
    conn.upstream_attempted_backends = 0;
    conn.req_start_us = monotonic_us();
    conn.json_arena.destroy();
    conn.jit_response_body = {};
    conn.jit_response_body_valid = false;
    // Per-request proxy state must start clean on EVERY request. reset() runs
    // only at connection alloc, so on a keep-alive-reused connection these flags
    // would otherwise leak from the previous request: a prior forward(set_path:)
    // would re-rewrite this request's path, and a stale proxy_resp_started /
    // upstream_abandoned would skew the 504 timeout logic. This is the canonical
    // new-request boundary (past the incomplete/pipeline-wait returns above), hit
    // exactly once per complete request, before route matching / handler dispatch.
    // `upstream_attempts` is request-local, but unlike the fields below it is
    // also a useful fail-closed witness for an unexpected live predecessor.  A
    // completed downstream request may discard it only after proving that the
    // predecessor's episode tombstone and every upstream transport owner are
    // settled.  Fresh transports and ambiguous predecessors retain the value so
    // deferred preflight rejects them as non-neutral.
    if (conn.downstream_completed_request_count != 0 && conn.upstream_attempts == 1 &&
        valid_upstream_episode(conn.upstream_episode) && !conn.upstream_episode_quarantined &&
        http1_pipeline_successor_tombstone_is_safe(conn) &&
        http1_pipeline_successor_upstream_owners_are_neutral(conn))
        conn.upstream_attempts = 0;
    conn.req_path_overridden = false;
    conn.req_path_override = {nullptr, 0};
    conn.req_body_overridden = false;
    conn.req_body_override_failed = false;
    conn.req_body_override = {nullptr, 0};
    conn.target_transform_id = 0;
    conn.target_transform_recorded = false;
    conn.req_header_owned_bytes = 0;
    conn.req_header_override_count = 0;  // forward(set_header:) — same leak risk
    conn.req_header_append_mask = 0;
    conn.req_header_remove_mask = 0;
    conn.req_header_override_overflow = false;
    conn.request_policy_id = 0;
    conn.request_policy_body_pending = false;
    conn.pending_forward_upstream_id = 0;
    conn.pending_forward_request_policy_id = 0;
    conn.pending_forward_response_policy_id = 0;
    conn.pending_forward_failure_policy_id = 0;
    conn.pending_forward_timeout_failure_policy_id = 0;
    if constexpr (requires(Loop* candidate, Connection& c) {
                      candidate->disarm_response_read_deadline(c);
                  }) {
        loop->disarm_response_read_deadline(conn);
    } else {
        conn.clear_response_read_deadline();
        conn.response_read_deadline_first_batch = false;
    }
    conn.request_body_fully_buffered = false;
    conn.request_upload_complete = false;
    conn.response_policy_id = 0;
    conn.response_policy_suppress_body = false;
    conn.failure_policy_id = 0;
    conn.timeout_failure_policy_id = 0;
    conn.failure_policy_suppress_body = false;
    conn.resp_header_mutation_pending_count = 0;
    conn.resp_header_mutation_pending_overflow = false;
    conn.resp_header_mutation_count = 0;
    conn.resp_header_mutation_overflow = false;
    if (conn.response_header_buf.valid()) conn.response_header_buf.reset();
    conn.response_header_timeout_armed = false;
    conn.proxy_resp_started = false;
    conn.upstream_abandoned = false;
    conn.upstream_keep_alive = false;
    conn.upstream_reused = false;
    conn.upstream_request_incomplete = false;
    conn.retry_req_send_len = 0;
    conn.retry_req_snapshot_replayable = true;
    conn.response_mutations_snapshotted = false;
    conn.req_body_streamed = false;
    if (loop->capture_ring) capture_stage_headers(conn, loop->capture_slice(conn));

    const bool kKeepAlive = !loop->is_draining();
    conn.keep_alive = kKeepAlive;

    // Route matching: config_ptr → active RouteConfig (may be null in tests).
    // Pin on the connection so handle_jit_outcome resumes (post-wait) see
    // the same config the route was matched against — hot-swap during a
    // long wait(ms) could otherwise resolve upstream_id against a
    // different upstream table.
    const RouteConfig* config = pinned_config_ptr(loop->config_ptr);
    conn.request_config.set_borrowed(config);
    const bool has_exact_inventory =
        config != nullptr && config->has_exact_strict_local_response_inventory();
    const bool has_strict_inventory =
        has_exact_inventory ||
        (config != nullptr && config->has_non_exact_strict_local_response_inventory());
    // Invalid/partial public metadata is globally terminal before request
    // accounting or any response publication.  An active exact table also
    // requires a complete origin-form HTTP/1.1 request and the full-target
    // fragment witness before either exact selection or canonical fallback.
    const u8 request_method_key = route_method_key(static_cast<LogHttpMethod>(conn.req_method));
    u16 pre_route_policy_id = 0;
    if (has_strict_inventory) {
        const auto entry_view = config->strict_local_response_view();
        if (!entry_view.valid_for(config)) {
            conn.req_start_us = 0;
            loop->close_conn(conn);
            return;
        }
        pre_route_policy_id = entry_view.pre_route_policy_id(request_method_key);
    }
    if (has_exact_inventory && (!conn.req_strict_h1_complete ||
                                conn.req_http_version != std::to_underlying(HttpVersion::Http11) ||
                                conn.req_path_canon.ptr == nullptr ||
                                conn.req_target_has_fragment || conn.req_malformed)) {
        // The request timestamp is provisionally captured before config pin,
        // but this fence deliberately precedes epoch/metrics acquisition.
        // Clear it so close_conn does not publish a matching epoch leave or
        // active-request decrement for ownership that was never acquired.
        conn.req_start_us = 0;
        loop->close_conn(conn);
        return;
    }
    if (conn.req_target_form_reject_before_pre_route ||
        (config != nullptr && config->host_scope_count != 0 &&
         !conn.capture_routing_host(pre_req))) {
        loop->epoch_enter();
        if (loop->metrics) loop->metrics->on_request_start();
        conn.resp_status = 400;
        format_static_response(conn,
                               400,
                               /*keep_alive=*/false,
                               conn.req_method == std::to_underlying(LogHttpMethod::Head),
                               ordinary_local_response_version(conn));
        conn.keep_alive = false;
        conn.transition_to_sending(&on_response_sent<Loop>);
        if (!client_send(loop, conn, conn.send_buf.data(), conn.send_buf.len()))
            close_conn_if_live(loop, conn);
        return;
    }
    if (pre_route_policy_id != 0 &&
        !pre_route_strict_local_response_request_is_admitted(conn, request_method_key)) {
        conn.req_start_us = 0;
        loop->close_conn(conn);
        return;
    }
    loop->epoch_enter();
    if (loop->metrics) loop->metrics->on_request_start();
    // Requests with transfer codings outside the HTTP/1.1 final-chunked subset
    // have no safe HTTP/1 body boundary for proxying. Reject them before route
    // handlers, upstream pool reuse/connect, or request mutations can observe
    // or publish the request. This follows the existing strict inventory and
    // pre-route fences, preserving their close-without-response contract.
    // Parse errors use bounded raw-header witnesses for both TE fields and a
    // leading line break after optional OWS. They do not scan body or pipeline.
    // Incomplete/malformed headers stay on the receive path until the first
    // header terminator arrives.
    if (reject_untrusted_request_framing) {
        conn.req_method = map_log_method(pre_req.method);
        conn.resp_status = 400;
        format_static_response(conn,
                               400,
                               /*keep_alive=*/false,
                               pre_req.method == HttpMethod::HEAD,
                               ordinary_local_response_version(conn));
        conn.keep_alive = false;
        conn.transition_to_sending(&on_response_sent<Loop>);
        if (!client_send(loop, conn, conn.send_buf.data(), conn.send_buf.len()))
            close_conn_if_live(loop, conn);
        return;
    }
    // The raw target witness covers both path and query. A literal fragment
    // delimiter is invalid before any route, handler or upstream effect;
    // percent-encoded %23 remains ordinary request-target data.
    // A literal fragment delimiter is invalid before any route, handler or
    // upstream effect; percent-encoded %23 remains ordinary request-target data.
    if (conn.req_target_has_fragment || conn.req_target_form_unsupported) {
        conn.resp_status = 400;
        format_static_response(conn,
                               400,
                               /*keep_alive=*/false,
                               conn.req_method == std::to_underlying(LogHttpMethod::Head),
                               ordinary_local_response_version(conn));
        conn.keep_alive = false;
        conn.transition_to_sending(&on_response_sent<Loop>);
        if (!client_send(loop, conn, conn.send_buf.data(), conn.send_buf.len()))
            close_conn_if_live(loop, conn);
        return;
    }
    if (config && !config->firewall_allows_peer(conn.peer_addr, conn.peer_port)) {
        conn.resp_status = 403;
        format_static_response(conn,
                               403,
                               /*keep_alive=*/false,
                               conn.req_method == std::to_underlying(LogHttpMethod::Head),
                               ordinary_local_response_version(conn));
        conn.keep_alive = false;
        conn.transition_to_sending(&on_response_sent<Loop>);
        send_terminal_response(loop, conn);
        return;
    }

    // Built-in Prometheus endpoint. Opt-in: only when the loop carries the
    // cross-shard metrics registry (main wires it under --metrics). Served on
    // the data listener at GET /metrics, ahead of route matching, and works
    // even with no RouteConfig. `if constexpr` keeps it out of loops/mocks that
    // don't expose the registry.
    //
    // RESERVED PATH: when --metrics is enabled, GET /metrics is a built-in
    // endpoint that intentionally shadows any user route on that path.
    // req_path_canon is the canonical-for-routing slice (leading/trailing '/'
    // stripped, query removed), so /metrics, /metrics/ and /metrics?x all match.
    // Only GET is intercepted — POST/PUT/DELETE/… /metrics fall through to
    // normal routing (they are not the scrape endpoint and must not return the
    // metrics body, keeping the behavior consistent with "Prometheus endpoint").
    if constexpr (requires { loop->all_shard_metrics; }) {
        if (loop->all_shard_metrics != nullptr &&
            conn.req_method == std::to_underlying(LogHttpMethod::Get) &&
            conn.req_path_canon.eq(Str{"metrics", 7})) {
            // Fixed 8 KiB exposition buffer. The current metric set (counters +
            // gauges + the 11-bucket latency histogram + _sum/_count) renders in
            // a few hundred bytes, so this has ample headroom. format_prometheus
            // is fail-closed: if the output would NOT fit it returns 0 (never a
            // truncated/invalid body) and we respond 500 instead of emitting
            // malformed Prometheus text. If the metric set ever outgrows 8 KiB,
            // bump this buffer — the 500 is the signal, not silent truncation.
            char mbuf[8192];
            const ShardMetrics kAgg =
                aggregate_metrics(loop->all_shard_metrics, loop->shard_metrics_count);
            range_int<0, range_constant<sizeof(mbuf)>().value() + 1> prometheus_len;
            const auto kLen = prometheus_len.try_set(format_prometheus(kAgg, mbuf, sizeof(mbuf)))
                                  ? prometheus_len.to<unsigned>()
                                  : 0u;
            if (kLen > 0) {
                conn.keep_alive = ordinary_local_response_may_persist(
                    loop, conn, /*terminal_baseline=*/conn.keep_alive);
                format_response_with_body(conn,
                                          200,
                                          mbuf,
                                          kLen,
                                          conn.keep_alive,
                                          false,
                                          ordinary_local_response_version(conn));
            } else {
                format_static_response(
                    conn, 500, /*keep_alive=*/false, false, ordinary_local_response_version(conn));
                conn.keep_alive = false;
            }
            conn.resp_status = kLen > 0 ? 200 : 500;
            conn.transition_to_sending(&on_response_sent<Loop>);
            if (!loop->submit_send(conn, conn.send_buf.data(), conn.send_buf.len()))
                close_conn_if_live(loop, conn);
            return;
        }
    }

    // Concrete pre-route policies retain firewall and the reserved metrics
    // endpoint's precedence, but execute before exact/prefix/unmatched routing.
    // Admission was established before request accounting above so an invalid
    // matching request cannot publish a response or route/upstream effect.
    if (pre_route_policy_id != 0) {
        handle_configured_strict_local_response(loop, conn, config, pre_route_policy_id);
        return;
    }

    const RouteEntry* route = nullptr;
    RouteParam route_params[kMaxRouteParams]{};
    u32 route_param_count = 0;
    if (config) {
        if (has_exact_inventory) {
            // Request accounting/firewall/metrics above may call out. Revalidate
            // here; reuse only through synchronous exact selection and publication.
            const auto exact_view = config->strict_local_response_view();
            if (!exact_view.valid_for(config)) {
                loop->close_conn(conn);
                return;
            }
            const bool has_normalized_exact_inventory =
                exact_view.has_slash_normalized_exact_strict_local_response_inventory();
            u16 exact_policy_id = 0;
            if (has_normalized_exact_inventory) {
                const auto selection = select_slash_normalized_exact_strict_local_response(
                    conn, exact_view, request_method_key);
                if (selection.state == SlashNormalizedExactSelectionState::InvalidInput) {
                    loop->close_conn(conn);
                    return;
                }
                if (selection.state == SlashNormalizedExactSelectionState::Match)
                    exact_policy_id = selection.policy_id;
            } else {
                // Preserve the established Raw-only fast path byte-for-byte: it
                // neither obtains the new witness nor invokes the normalizer.
                constexpr i64 kMaxReqPath = sizeof(conn.req_path);
                i64 raw_target_len = 0;
                while (raw_target_len < kMaxReqPath && conn.req_path[raw_target_len] != '\0')
                    raw_target_len++;
                exact_policy_id = exact_view.match_exact_strict_local_response(
                    Str{conn.req_path, raw_target_len}, request_method_key);
            }
            if (exact_policy_id != 0) {
                if (!exact_strict_local_response_request_is_admitted(conn)) {
                    loop->close_conn(conn);
                    return;
                }
                conn.http1_pipeline_boundary_owners_settled = false;
                handle_configured_strict_local_response_in_scope(
                    loop, conn, config, exact_policy_id, exact_view);
                return;
            }
        }
        // Use the parser-supplied canonical view (PR #50 round 7 path A)
        // to skip the redundant canon scan and the strlen-style scan
        // over conn.req_path. The parser only populates path_canon for
        // origin-form request-targets; non-origin-form (asterisk-form
        // "*", authority-form "host:port") leaves req_path_canon as
        // {nullptr, 0}, and match_canonical's null-ptr guard returns
        // nullptr (miss) so those targets cannot fall into a "/" catchall.
        // {non-null ptr, len=0} remains a legitimate canonical view of
        // the origin-form root "/" and dispatches normally.
        route = config->match_canonical(conn.req_path_canon,
                                        request_method_key,
                                        route_params,
                                        &route_param_count,
                                        kMaxRouteParams,
                                        conn.routing_host());
    }

    if (route && route->request_body_limit != 0) {
        const u16 status =
            conn.req_client_has_transfer_encoding ? 411
            : conn.req_client_has_content_length &&
                    conn.req_content_length > range_int{route->request_body_limit}.value()
                ? 413
                : 0;
        if (status != 0) {
            conn.keep_alive = false;
            conn.resp_status = status;
            format_static_response(conn,
                                   status,
                                   false,
                                   http1_request_is_head(conn),
                                   ordinary_local_response_version(conn));
            conn.transition_to_sending(&on_response_sent<Loop>);
            send_terminal_response(loop, conn);
            return;
        }
    }

    // Matched routes always win. Only a genuine miss consults the generic
    // configured unmatched table; the helper returns false exclusively for the
    // metadata-absent or valid-table/no-applicable-slot legacy-200 cases.
    if (route == nullptr && handle_configured_unmatched_response(loop, conn, config)) return;

    if (route != nullptr &&
        route->forward_preflight_mode == ForwardPreflightMode::AfterCanonicalSelection) {
        if (!deferred_canonical_selection_route_is_valid(conn, route, config, route->fn) ||
            !deferred_canonical_selection_state_is_neutral(conn)) {
            loop->close_conn(conn);
            return;
        }
    } else if (route != nullptr && route->forward_preflight_mode ==
                                       ForwardPreflightMode::AfterRequestFramingSelection) {
        if (!deferred_request_framing_selection_route_is_valid(conn, route, config, route->fn) ||
            !deferred_canonical_selection_state_is_neutral(conn)) {
            loop->close_conn(conn);
            return;
        }
    } else if (!prepare_response_read_deadline_preflight(loop, conn, route, config)) {
        return;
    }

    // Per-route rate limit (fixed window). Enforced after route match, before
    // dispatch. A route may stack several rules; a request must pass every one,
    // each metered by its own key tuple (IP / header / query / cookie / param;
    // empty = per-client-IP). The limiter is per-shard (one thread each), so a
    // thread_local table needs no atomics — same rationale as the parse cache.
    if (route && route->rate_limit.count > 0 && config) {
        constexpr i64 kMaxPath = Connection::kMaxReqPathLen;
        i64 path_len = 0;
        while (path_len < kMaxPath && conn.req_path[path_len] != '\0') path_len++;
        RateLimitKeyInput key_in;
        key_in.peer_addr = conn.peer_addr;
        key_in.req_buf = reinterpret_cast<const char*>(conn.recv_buf.data());
        key_in.req_header_end = range_int{conn.req_header_end}.template to<i64>();
        key_in.path = conn.req_path;
        key_in.path_len = path_len;
        key_in.params = route_params;
        key_in.param_count = range_int{route_param_count}.template to<i64>();
        const RateLimitDecision rate_limit = rate_limit_decision(
            loop, route->rate_limit, route->rate_limit_ids, key_in, monotonic_us());
        if constexpr (requires { loop->metrics; }) {
            if (loop->metrics) loop->metrics->on_rate_limit(rate_limit);
        }
        if (!rate_limit.allowed) {
            conn.resp_status = 429;
            const bool headers_only = conn.req_method == std::to_underlying(LogHttpMethod::Head);
            if (rate_limit.retry_known) {
                char retry_after[20];
                const i64 retry_len =
                    rate_limit_retry_after_value(rate_limit.next_wait_us, retry_after);
                const char* reason = status_reason(429);
                Http1BufferExtent reason_len;
                decltype(conn.send_buf.len()) reason_bytes = 0;
                if (!reason_len.try_set(reason ? __builtin_strlen(reason) : 0) ||
                    !reason_len.to(&reason_bytes))
                    reason_bytes = 0;
                const ResponseHeaderKV retry_header{"Retry-After", 11, retry_after, retry_len};
                format_response_with_body_and_headers(conn,
                                                      429,
                                                      reason,
                                                      reason_bytes,
                                                      &retry_header,
                                                      1,
                                                      /*keep_alive=*/false,
                                                      /*body_is_fallback_reason_phrase=*/true,
                                                      /*suppress_default_content_type=*/true,
                                                      headers_only,
                                                      headers_only,
                                                      ordinary_local_response_version(conn));
            } else {
                format_static_response(conn,
                                       429,
                                       /*keep_alive=*/false,
                                       headers_only,
                                       ordinary_local_response_version(conn));
            }
            conn.keep_alive = false;
            conn.transition_to_sending(&on_response_sent<Loop>);
            send_terminal_response(loop, conn);
            return;
        }
    }

    if constexpr (requires { loop->live_dns_target(config, 0u); }) {
        if (route && route->action == RouteAction::Proxy &&
            loop->live_dns_target(config, route->upstream_id)) {
            conn.resp_status = 503;
            format_static_response(conn,
                                   503,
                                   false,
                                   http1_request_is_head(conn),
                                   ordinary_local_response_version(conn));
            conn.keep_alive = false;
            conn.transition_to_sending(&on_response_sent<Loop>);
            send_terminal_response(loop, conn);
            return;
        }
    }

    conn.set_live_dns_pinned(false);

    // @throttle: arm per-connection downstream pacing for this request's response
    // (0 = unthrottled). The token bucket starts empty (tat = 0 ⇒ the first chunk
    // goes immediately, then paced). client_send advances tat by len*1e9/bps at
    // full precision (see there) — there is no precomputed ns-per-byte, which
    // would round to 0 and silently disable throttling for rates >= ~1 GB/s.
    range_int<0, __int128_t{UINT32_MAX} + 1> cache_route;
    if (route && !cache_route.try_set(route - config->routes)) cache_route = {};
    http_cache_prepare(conn,
                       config,
                       cache_route.to<CacheIdentityWord>(),
                       route ? route->http_cache_ttl : 0,
                       conn.recv_buf.data(),
                       conn.req_header_end);
    conn.throttle_down_bps = route ? route->throttle_down_bps : 0;
    conn.throttle_tat_ns = 0;
    conn.active_compress = route ? route->compress : RouteCompressConfig{};
    conn.negotiated_encoding = HttpEncoding::Identity;
    if (conn.active_compress.enabled()) {
        const Str ae = find_h1_request_header(conn.recv_buf.data(),
                                              static_cast<i64>(conn.req_header_end),
                                              lit_str("Accept-Encoding"));
        conn.negotiated_encoding = http_negotiate_encoding(ae, conn.active_compress.to_policy());
    }
#if RUT_ENABLE_WEBSOCKET
    // Per-request terminate config from the matched route, set for EVERY request (not just
    // the Proxy branch) so stale state from a prior keep-alive request — e.g. a terminate
    // route that returned a normal response, followed by a JIT websocket()/forward() — can
    // never mis-arm a later 101 as terminate.
    const bool ws_term = route && route->ws_terminate &&
                         (route->action == RouteAction::Proxy ||
                          (route->action == RouteAction::JitHandler && route->fn != nullptr));
    conn.is_ws_terminate_route = ws_term;
    conn.ws_handler = ws_term ? route->ws_frame_handler : nullptr;
    conn.ws_open_handler = ws_term ? route->ws_open_handler : nullptr;
    conn.ws_close_handler = ws_term ? route->ws_close_handler : nullptr;
    conn.ws_subprotocol = ws_term ? route->ws_subprotocol : Str{};
    conn.ws_negotiated_subprotocol = {};
    conn.ws_downstream_deflate = {};
    conn.ws_upstream_deflate = {};
    conn.ws_max_message_size = ws_term ? route->ws_max_message_size : 0;
    conn.ws_close_code = ws_term ? route->ws_close_code : 1000;
    conn.ws_close_reason = ws_term ? route->ws_close_reason : Str{};
    conn.ws_policy_route_index =
        ws_term && (route->ws_forward_text_count || route->ws_close_policy_count)
            ? cache_route.value()
            : -1;
    conn.ws_forward_text = ws_term ? route->ws_forward_text : WsTextRewrite{};
#endif

    if (route && route->action == RouteAction::Proxy) {
#if RUT_ENABLE_WEBSOCKET
        if (!ws_prepare_handshake_before_forward(loop, conn)) return;
#endif
        if (route->upstream_id < config->upstream_count &&
            !config->upstreams[route->upstream_id].http2 &&
            try_http_cache_response(loop, conn, route->upstream_id))
            return;
        conn.state = ConnState::Proxying;
        auto& target = config->upstreams[route->upstream_id];
        if (target.http2 && h1ws_h2_start(loop, conn, route, route->upstream_id)) return;
        if (target.http2 || (target.tls.enabled && conn.req_wants_upgrade)) {
            conn.pending_handler_fn = nullptr;
            conn.resp_status = 503;
            format_static_response(conn,
                                   503,
                                   false,
                                   http1_request_is_head(conn),
                                   ordinary_local_response_version(conn));
            conn.keep_alive = false;
            conn.transition_to_sending(&on_response_sent<Loop>);
            send_terminal_response(loop, conn);
            return;
        }
        // Upstream concurrency cap: if the backend is already at its in-flight
        // limit, shed this request with 503 before opening a connection to it.
        // Otherwise take a slot, released on every exit path (completion via
        // release_upstream_slot at body-done; failure/close via close_conn).
        if (target.max_inflight != 0) {
            bool acquired = true;
            if constexpr (requires { loop->upstream_acquire(route->upstream_id, 1u); }) {
                acquired = loop->upstream_acquire(route->upstream_id, target.max_inflight);
            }
            if (!acquired) {
                conn.resp_status = 503;
                format_static_response(
                    conn, 503, /*keep_alive=*/false, http1_request_is_head(conn));
                conn.keep_alive = false;
                conn.transition_to_sending(&on_response_sent<Loop>);
                send_terminal_response(loop, conn);
                return;
            }
            conn.upstream_slot_held = true;
            conn.upstream_slot_uid = route->upstream_id;
        }
        constexpr i64 kUpstreamNameCap = sizeof(conn.upstream_name);
        const i64 name_len = range_int{target.name_len}.value();
        for (i64 i = 0; i < kUpstreamNameCap && i < name_len; i++)
            conn.upstream_name[i] = target.name[i];
        if (name_len < kUpstreamNameCap)
            conn.upstream_name[name_len] = '\0';
        else
            conn.upstream_name[kUpstreamNameCap - 1] = '\0';
        conn.upstream_idx = route->upstream_id;
        // (terminate-mode config is set unconditionally above, for every request)
        conn.upstream_attempts = 1;  // initial attempt; on_upstream_connected retries
        conn.upstream_start_us = monotonic_us();
        const auto kBackend =
            (target.hc_require_initial_success || target.failover_mask != 0) &&
                    !current_health_generation(loop, conn.request_config.config_ptr())
                ? target.addr_count
                : select_forward_backend(conn.request_config.config_ptr(),
                                         conn.shard_id,
                                         conn.forward_load_balance,
                                         route->upstream_id,
                                         target.addr_count,
                                         conn.upstream_start_us);
        detail::BackendSlot selected_backend;
        if (kBackend >= target.addr_count || !selected_backend.try_set(kBackend)) {
            release_upstream_slot(loop, conn);
            conn.pending_handler_fn = nullptr;
            conn.resp_status = 503;
            format_static_response(conn,
                                   503,
                                   false,
                                   http1_request_is_head(conn),
                                   ordinary_local_response_version(conn));
            conn.keep_alive = false;
            conn.transition_to_sending(&on_response_sent<Loop>);
            send_terminal_response(loop, conn);
            return;
        }
        conn.upstream_backend_idx = selected_backend.to<u8>();
        conn.upstream_attempted_backends = detail::backend_bit(selected_backend);
        hold_backend_active(conn);

        // Idle reuse: borrow a live keep-alive socket to this endpoint from the
        // per-shard pool and skip the TCP connect, driving the post-connect path
        // directly with a synthetic success. On a miss, fall through to a fresh
        // connect. `upstream_reused` lets a send/recv failure before any response
        // byte fall back to a fresh connect (idempotent methods only).
        if constexpr (requires {
                          loop->reuse_idle_upstream(
                              conn, route->upstream_id, selected_backend.to<u8>());
                      }) {
            if (loop->reuse_idle_upstream(conn, route->upstream_id, selected_backend.to<u8>())) {
                conn.upstream_reused = true;
                // Driving on_upstream_connected inline skips the UpstreamConnect
                // dispatch that refreshes the wheel to upstream_timeout, so refresh
                // here — else a reused send that parks (EPOLLOUT) or a stalled
                // backend would wait the longer keepalive deadline.
                if constexpr (requires { loop->timer.refresh(&conn, loop->upstream_timeout); }) {
                    loop->timer.refresh(&conn, loop->upstream_timeout);
                }
                on_upstream_connected<Loop>(static_cast<void*>(loop),
                                            conn,
                                            IoEvent{conn.id,
                                                    0,
                                                    0,
                                                    0,
                                                    IoEventType::UpstreamConnect,
                                                    0,
                                                    0,
                                                    conn.upstream_episode});
                return;
            }
        }

        const i32 kUpstreamFd = UpstreamPool::create_socket();
        if (kUpstreamFd < 0) {
            conn.release_backend_active();
            conn.resp_status = kStatusBadGateway;
            format_static_response(conn, 502, false, http1_request_is_head(conn));
            conn.keep_alive = false;
            conn.transition_to_sending(&on_response_sent<Loop>);
            send_terminal_response(loop, conn);
            return;
        }
        conn.upstream_fd = kUpstreamFd;
        conn.set_slots(nullptr, nullptr, nullptr, &on_upstream_connected<Loop>);
        if (!loop->submit_connect(conn, &target.addrs[kBackend], sizeof(target.addrs[kBackend]))) {
            detach_upstream_close(loop, conn);
            conn.upstream_idx = 0;
            conn.resp_status = kStatusBadGateway;
            format_static_response(conn, 502, false, http1_request_is_head(conn));
            conn.keep_alive = false;
            conn.transition_to_sending(&on_response_sent<Loop>);
            send_terminal_response(loop, conn);
            return;
        }
        arm_connect_timeout(loop, conn, target);
    } else if (route && route->action == RouteAction::Static) {
        conn.resp_status = route->status_code;
        conn.keep_alive =
            ordinary_local_response_may_persist(loop, conn, /*terminal_baseline=*/kKeepAlive);
        format_static_response(conn,
                               route->status_code,
                               conn.keep_alive,
                               conn.req_method == std::to_underlying(LogHttpMethod::Head),
                               ordinary_local_response_version(conn));
        conn.transition_to_sending(&on_response_sent<Loop>);
        send_terminal_response(loop, conn);
    } else if (route && route->action == RouteAction::JitHandler && route->fn) {
        if (route->needs_req_body) {
            if (conn.req_body_mode == BodyMode::Chunked) {
                conn.resp_status = 400;
                format_static_response(conn,
                                       400,
                                       /*keep_alive=*/false,
                                       conn.req_method == std::to_underlying(LogHttpMethod::Head),
                                       ordinary_local_response_version(conn));
                conn.keep_alive = false;
                conn.transition_to_sending(&on_response_sent<Loop>);
                send_terminal_response(loop, conn);
                return;
            }
            if (conn.req_body_mode == BodyMode::ContentLength && conn.req_body_remaining > 0) {
                conn.transition_to_reading_body(&on_jit_request_body_recvd<Loop>);
                loop->submit_recv(conn);
                return;
            }
        }
        conn.handler_state = 0;  // entry state
        conn.transition_to_exec_handler_wait();
        auto* ctx = conn.reset_jit_ctx();
        ctx->state = 0;
        ctx->resume_event_kind = std::to_underlying(jit::YieldKind::Timer);
        ctx->resume_event_result = 0;
        ctx->route_param_count = route_param_count;
        for (u32 i = 0; i < route_param_count; i++) ctx->route_params[i] = route_params[i];
        conn.send_buf.reset();
        const u32 jit_request_len =
            conn.response_read_deadline_state == ResponseReadDeadlineState::Preflight &&
                    inspect_response_read_deadline_coalesced_get_phase1(conn)
                ? conn.req_header_end
                : conn.recv_buf.len();
        auto outcome = invoke_jit_handler(route->fn,
                                          &conn,
                                          *ctx,
                                          conn.recv_buf.data(),
                                          jit_request_len,
                                          /*arena=*/nullptr,
                                          loop);
        handle_jit_outcome<Loop>(loop, conn, outcome, route->fn, kKeepAlive, route);
    } else {
        conn.resp_status = kStatusOK;
        conn.keep_alive =
            ordinary_local_response_may_persist(loop, conn, /*terminal_baseline=*/kKeepAlive);
        const bool headers_only = conn.req_method == std::to_underlying(LogHttpMethod::Head);
        const HttpVersion response_version = ordinary_local_response_version(conn);
        if (response_version == HttpVersion::Http11 && !headers_only) {
            conn.send_buf.reset();
            if (conn.keep_alive)
                conn.send_buf.append_up_to_capacity(reinterpret_cast<const u8*>(kResponse200),
                                                    kResponse200Len);
            else
                conn.send_buf.append_up_to_capacity(reinterpret_cast<const u8*>(kResponse200Close),
                                                    kResponse200CloseLen);
        } else {
            format_static_response(conn, 200, conn.keep_alive, headers_only, response_version);
        }
        conn.transition_to_sending(&on_response_sent<Loop>);
        send_terminal_response(loop, conn);
    }
}

[[nodiscard]] inline bool checked_buffered_request_end(const Connection& conn,
                                                       i64 remaining,
                                                       i64* end) {
    range_int<0> content, pending;
    if (!end || !content.try_set(conn.req_content_length) || !pending.try_set(remaining))
        return false;
    range_int<0, __int128_t{UINT32_MAX} + 1> buffered_body;
    if (!buffered_body.try_set((content - pending).value())) return false;
    const auto candidate = range_int{conn.req_header_end} + buffered_body;
    if (candidate.value() > range_int{conn.recv_buf.len()}.value()) return false;
    *end = candidate.value();
    return true;
}

// The logical counters may span many slices. Stage both full-width sums
// before publishing either, even when only the second addition fails.
[[nodiscard]] inline bool account_request_bytes(Connection& conn, Http1BufferExtent bytes) {
    i64 downstream = conn.downstream_req_size;
    i64 request = conn.req_size;
    if (downstream < 0 || request < 0 || !try_add_to(&downstream, bytes.value()) ||
        !try_add_to(&request, bytes.value()))
        return false;
    conn.downstream_req_size = downstream;
    conn.req_size = request;
    return true;
}

[[nodiscard]] inline bool advance_buffered_request_body(Connection& conn,
                                                        Http1BufferExtent received) {
    range_int<1> pending;
    if (!pending.try_set(conn.req_body_remaining)) return false;
    // Ordinary receives may include the beginning of the next request.
    const auto consume = received.min(pending);
    const auto remaining = pending - consume;
    i64 end = 0;
    if (!checked_buffered_request_end(conn, remaining.value(), &end) ||
        !account_request_bytes(conn, consume))
        return false;
    conn.req_body_remaining = remaining.value();
    conn.req_initial_send_len = end;
    return true;
}

template <typename Loop>
void on_jit_request_body_recvd(void* lp, Connection& conn, IoEvent ev) {
    auto* loop = static_cast<Loop*>(lp);
    Http1BufferExtent received;
    if (ev.result <= 0 || conn.req_body_mode != BodyMode::ContentLength ||
        !received.try_set(ev.result) || !advance_buffered_request_body(conn, received)) {
        loop->close_conn(conn);
        return;
    }

    if (conn.req_body_remaining > 0) {
        conn.transition_to_reading_body(&on_jit_request_body_recvd<Loop>);
        loop->submit_recv(conn);
        return;
    }

    const RouteConfig* config = conn.request_config.config_ptr();
    const RouteEntry* route = nullptr;
    RouteParam route_params[kMaxRouteParams]{};
    u32 route_param_count = 0;
    if (config) {
        const u8 kMethodKey = route_method_key(static_cast<LogHttpMethod>(conn.req_method));
        route = config->match_canonical(conn.req_path_canon,
                                        kMethodKey,
                                        route_params,
                                        &route_param_count,
                                        kMaxRouteParams,
                                        conn.routing_host());
    }
    if (!prepare_response_read_deadline_preflight(loop, conn, route, config)) return;
    if (!route || route->action != RouteAction::JitHandler || !route->fn) {
        loop->close_conn(conn);
        return;
    }

    conn.handler_state = 0;
    conn.transition_to_exec_handler_wait();
    auto* ctx = conn.reset_jit_ctx();
    ctx->state = 0;
    ctx->resume_event_kind = std::to_underlying(jit::YieldKind::Timer);
    ctx->resume_event_result = 0;
    ctx->route_param_count = route_param_count;
    for (u32 i = 0; i < route_param_count; i++) ctx->route_params[i] = route_params[i];
    conn.send_buf.reset();
    auto outcome = invoke_jit_handler(route->fn,
                                      &conn,
                                      *ctx,
                                      conn.recv_buf.data(),
                                      conn.recv_buf.len(),
                                      /*arena=*/nullptr,
                                      loop);
    handle_jit_outcome<Loop>(loop, conn, outcome, route->fn, conn.keep_alive);
}

template <typename Loop>
void on_request_policy_body_recvd(void* lp, Connection& conn, IoEvent ev) {
    auto* loop = static_cast<Loop*>(lp);
    const bool fixed_upload =
        conn.response_read_deadline_state == ResponseReadDeadlineState::Validated &&
        response_read_deadline_profile_is_fixed_upload(conn.response_read_deadline_profile);
    if (ev.result <= 0 || !conn.request_policy_body_pending ||
        conn.req_body_mode != BodyMode::ContentLength || conn.req_body_remaining == 0) {
        loop->close_conn(conn);
        return;
    }

    Http1BufferExtent received;
    if (fixed_upload) {
        const auto& proof = conn.response_read_deadline_upload;
        const RouteConfig* config = conn.request_config.config_ptr();
        if (config == nullptr || proof.route_index >= config->route_count ||
            proof.handler_generation != conn.handler_gen ||
            config->routes[proof.route_index].fn != proof.route_fn ||
            conn.recv_buf.len() > proof.raw_total_length) {
            loop->close_conn(conn);
            return;
        }
        // wait() may harvest and append multiple multishot Recv CQEs before
        // dispatching the first callback. Account the authoritative cumulative
        // buffer delta exactly once; later records either find the body slot
        // cleared at completion or observe a zero delta while the same live recv
        // remains armed. Never clamp bytes past the promised request boundary.
        Http1BufferExtent previous;
        if (!previous.try_set(conn.req_initial_send_len) ||
            !received.try_set((range_int{conn.recv_buf.len()} - previous).value()) ||
            received > conn.req_body_remaining) {
            loop->close_conn(conn);
            return;
        }
    } else if (!received.try_set(ev.result)) {
        loop->close_conn(conn);
        return;
    }
    if (!advance_buffered_request_body(conn, received)) {
        loop->close_conn(conn);
        return;
    }
    if (conn.req_body_remaining > 0) {
        if (fixed_upload && !response_read_deadline_fixed_upload_route_stable(conn, false)) {
            loop->close_conn(conn);
            return;
        }
        conn.transition_to_reading_body(&on_request_policy_body_recvd<Loop>);
        if (!loop->submit_recv(conn)) loop->close_conn(conn);
        return;
    }

    JitDispatchOutcome outcome{};
    outcome.kind = JitDispatchOutcome::Kind::Forward;
    outcome.upstream_id = conn.pending_forward_upstream_id;
    outcome.request_policy_id = conn.pending_forward_request_policy_id;
    outcome.response_policy_id = conn.pending_forward_response_policy_id;
    outcome.failure_policy_id = conn.pending_forward_failure_policy_id;
    outcome.timeout_failure_policy_id = conn.pending_forward_timeout_failure_policy_id;
    if (fixed_upload) {
        if (!response_read_deadline_fixed_upload_route_stable(conn, true)) {
            loop->close_conn(conn);
            return;
        }
        outcome.policy_bundle_id = conn.response_read_deadline_bundle_id;
        outcome.response_read_timeout_seconds = conn.response_read_deadline_seconds;
    }
    conn.request_policy_body_pending = false;
    conn.pending_forward_upstream_id = 0;
    conn.pending_forward_request_policy_id = 0;
    conn.pending_forward_response_policy_id = 0;
    conn.pending_forward_failure_policy_id = 0;
    conn.pending_forward_timeout_failure_policy_id = 0;
    // No handler is re-entered: the Forward outcome and pinned request config
    // are sufficient for the normal dispatch path to validate/rebuild once.
    handle_jit_outcome<Loop>(loop, conn, outcome, nullptr, conn.keep_alive);
}

// A zero-byte completion is final only when no bytes remain.
[[nodiscard]] inline bool advance_client_send(Connection& conn,
                                              Http1BufferExtent length,
                                              i64 result) {
    Http1BufferExtent sent, next;
    if (!sent.try_set(result) ||
        !next.try_set_at_most(range_int{conn.send_progress} + sent, length) ||
        (sent == 0 && next < length.value()))
        return false;
    conn.send_progress = next.to<decltype(conn.send_progress)>();
    return true;
}

template <typename Loop>
void on_response_sent(void* lp, Connection& conn, IoEvent ev) {
    auto* loop = static_cast<Loop*>(lp);
    const auto length =
        range_int{conn.local_body_send_len != 0 ? conn.local_body_send_len : conn.send_buf.len()};
    if (!advance_client_send(conn, length, ev.result)) {
        loop->close_conn(conn);
        return;
    }
    const auto progress = range_int{conn.send_progress};
    if (progress < length.value()) {
        conn.transition_to_sending(&on_response_sent<Loop>);
        const u8* src =
            conn.local_body_send_len != 0 ? conn.local_body_cursor.data() : conn.send_buf.data();
        const auto start = progress.min(range_constant<UINT32_MAX - 1>());
        if (!client_send(loop, conn, src + start.index(), (length - progress).value()) &&
            conn.fd >= 0)
            loop->close_conn(conn);
        return;
    }

    conn.send_progress = 0;
    if (conn.local_body_send_len != 0) {
        const auto sent = range_int{conn.local_body_send_len};
        range_int<1, UINT32_MAX> step;
        conn.local_body_cursor = conn.local_body_cursor.advance(
            step.try_set(sent.value()) ? step.value() : sent.value());
        conn.local_body_send_len = 0;
    }
    if (conn.local_body_remaining != 0) {
        // The config stays pinned through the send completion. Submit its
        // immutable body directly instead of copying it through the send slice.
        // Plaintext local bodies are immutable RouteConfig storage and can be
        // submitted as one remaining span. TLS still feeds the existing
        // bounded chunks so its record/output path is unchanged.
        const auto remaining = range_int{conn.local_body_remaining};
        auto n = remaining.template to<decltype(conn.local_body_remaining)>();
        if (conn.tls_active) {
            constexpr auto kMaxDirectBodySend = range_constant<64 * 1024>();
            n = remaining.min(kMaxDirectBodySend).template to<decltype(n)>();
            conn.local_body_remaining = (remaining - kMaxDirectBodySend)
                                            .max(range_constant<0>())
                                            .template to<decltype(conn.local_body_remaining)>();
        } else {
            conn.local_body_remaining = 0;
        }
        conn.local_body_send_len = n;
        conn.transition_to_sending(&on_response_sent<Loop>);
        if constexpr (requires(Loop* l, Connection& c) { l->submit_send_file(c, 0, 0u, 0u); }) {
            // A plaintext body with a sealed memfd leaves by sendfile: the
            // socket takes page-cache pages instead of a copy of the bytes.
            range_int<0, __int128_t{UINT32_MAX} + 1> body_offset;
            if (conn.local_body_file_fd >= 0 && !conn.tls_active && conn.local_body_base.valid() &&
                body_offset.try_set(conn.local_body_cursor.data() - conn.local_body_base.data())) {
                const auto outcome = loop->submit_send_file(
                    conn,
                    conn.local_body_file_fd,
                    body_offset.template to<decltype(conn.local_body_send_len)>(),
                    n);
                if (outcome == decltype(outcome)::Armed) {
                    throttle_advance(conn, range_int{n});
                    return;
                }
                if (outcome == decltype(outcome)::CompletedSync) {
                    // Every byte is already on the wire and no SQE was
                    // queued for it (see IoUringBackend::add_send_file) — a
                    // keep-alive body that finished in one sendfile(2) call
                    // needs no round trip through the ring to be accounted.
                    // Drive it through the same dispatch_event() a real Send
                    // CQE would have taken (conn.on_send is on_response_sent,
                    // set by transition_to_sending above), with the byte
                    // count we already know instead of one read back from a
                    // CQE. submit_send_file left pending_ops/send_armed
                    // untouched for this outcome, matching the fact that no
                    // SQE — and so no completion — is outstanding.
                    throttle_advance(conn, range_int{n});
                    IoEvent synthetic{};
                    synthetic.conn_id = conn.id;
                    synthetic.type = IoEventType::Send;
                    synthetic.result = detail::checked_io_result(n);
                    // Bound the recursion this synchronous dispatch can cause
                    // (it may complete the whole response and pipeline_dispatch
                    // the next pipelined request, whose handler can reach this
                    // same branch again) to exactly one nested level: while
                    // this flag is set, submit_send_file refuses to hand back
                    // another CompletedSync outcome, so any sendfile completion
                    // reached from inside this dispatch_event call arms an
                    // ordinary SQE instead of recursing further.
                    if constexpr (requires(Loop* l) { l->in_sync_send_completion; }) {
                        loop->in_sync_send_completion = true;
                        loop->dispatch_event(conn, synthetic);
                        loop->in_sync_send_completion = false;
                    } else {
                        loop->dispatch_event(conn, synthetic);
                    }
                    return;
                }
                // Failed: fall through to the memory send below.
            }
        }
        if (!client_send(loop, conn, conn.local_body_cursor.data(), n) && conn.fd >= 0)
            loop->close_conn(conn);
        return;
    }
    // Send complete — clear all slots (will set on_recv for keep-alive below).
    conn.clear_slots();
    const u32 response_size =
        conn.local_response_size ? conn.local_response_size : conn.send_buf.len();
    // Response bytes no longer borrow the request-local JSON arena.
    release_completed_jit_json(conn);
    conn.local_body_cursor = {};
    conn.local_body_base = {};
    conn.local_body_file_fd = -1;
    conn.local_response_size = 0;
    on_request_complete(loop, conn, conn.resp_status, response_size);
    conn.send_buf.reset();
    loop->epoch_leave();

    detach_upstream_close(loop, conn);
    conn.upstream_idx = 0;

    if (loop->is_draining() || !conn.keep_alive) {
        close_conn_after_complete_response(loop, conn);
        return;
    }

    const PipelineTransitionResult kTransition = pipeline_shift(conn);
    if (kTransition == PipelineTransitionResult::Advanced) {
        pipeline_dispatch<Loop>(loop, conn);
        return;
    }
    if (kTransition == PipelineTransitionResult::LimitExceeded) {
        loop->close_conn(conn);
        return;
    }
    conn.pipeline_depth = 0;
    conn.http1_pipeline_boundary_owners_settled = false;
    conn.reset_request_receive_buffer();
    conn.transition_to_reading_header(&on_header_received<Loop>);
    if (!loop->submit_recv(conn)) loop->close_conn(conn);
}

template <typename Loop>
void on_jit_wait_send_sent(void* lp, Connection& conn, IoEvent ev) {
    auto* loop = static_cast<Loop*>(lp);
    const auto length = range_int{conn.send_buf.len()};
    if (!advance_client_send(conn, length, ev.result)) {
        loop->close_conn(conn);
        return;
    }
    const auto progress = range_int{conn.send_progress};
    if (progress < length.value()) {
        conn.transition_to_sending(&on_jit_wait_send_sent<Loop>);
        const auto start = progress.min(range_constant<UINT32_MAX - 1>());
        if (!client_send(
                loop, conn, conn.send_buf.data() + start.index(), (length - progress).value()) &&
            conn.fd >= 0)
            loop->close_conn(conn);
        return;
    }
    if (!length.to(&conn.resume_event_result)) {
        loop->close_conn(conn);
        return;
    }

    conn.send_progress = 0;
    conn.send_buf.reset();
    conn.transition_to_exec_handler_wait();
    conn.recv_paused_for_send = false;
    conn.resume_event_kind = jit::YieldKind::Send;
    resume_jit_handler<Loop>(loop, conn);
}

inline bool collect_effective_response_headers(const Connection& conn,
                                               const RouteConfig* cfg,
                                               u16 static_set_index,
                                               ResponseHeaderKV* out,
                                               u32 capacity,
                                               u32* out_count,
                                               bool* out_suppress_default_content_type = nullptr) {
    *out_count = 0;
    if (out_suppress_default_content_type != nullptr) *out_suppress_default_content_type = false;
    if (conn.resp_header_mutation_overflow ||
        conn.resp_header_mutation_count > Connection::kMaxRespHeaderMutations)
        return false;
    constexpr auto max_fields = range_constant<RouteConfig::kMaxHeadersPerSet>() +
                                range_constant<Connection::kMaxRespHeaderMutations>();
    range_int<0, max_fields.value() + 1> count;
    auto append = [&](ResponseHeaderKV field) {
        range_int<1, max_fields.value() + 1> next;
        if (count >= capacity || !next.try_set((count + range_constant<1>()).value())) return false;
        const auto slot = next - range_constant<1>();
        count = next;
        out[slot.index()] = field;
        return true;
    };
    if (static_set_index != 0 && cfg != nullptr &&
        static_set_index <= cfg->response_header_set_count) {
        range_int<1, __int128_t{RouteConfig::kMaxResponseHeaderSets} + 1> set;
        if (!set.try_set(static_set_index)) return false;
        const auto& ref = cfg->response_header_sets[(set - range_constant<1>()).index()];
        if (ref.count > capacity || ref.count > RouteConfig::kMaxHeadersPerSet ||
            range_int{ref.offset} + range_int{ref.count} > RouteConfig::kMaxHeaderPoolEntries)
            return false;
        const auto static_count = range_int{ref.count}.value();
        if (static_count != 0) {
            range_int<0, RouteConfig::kMaxHeaderPoolEntries> pool_start;
            if (!pool_start.try_set(ref.offset)) return false;
            using StaticHeaderIndex = range_int<0, RouteConfig::kMaxHeadersPerSet>;
            for (StaticHeaderIndex i; i.value() < static_count;) {
                range_int<0, RouteConfig::kMaxHeaderPoolEntries> index;
                if (!index.try_set((pool_start + i).value())) return false;
                const auto& key = cfg->header_keys[index.index()];
                const auto& value = cfg->header_values[index.index()];
                if (!append({key.data, key.len, value.data, value.len})) return false;
                const auto next = i + range_constant<1>();
                if (next.value() == static_count) break;
                if (!i.try_set(next.value())) return false;
            }
        }
    }
    using MutationIndex = range_int<0, Connection::kMaxRespHeaderMutations>;
    const auto mutation_count = range_int{conn.resp_header_mutation_count}.value();
    for (MutationIndex mi; mi.value() < mutation_count;) {
        const auto& mutation = conn.resp_header_mutations[mi.index()];
        const bool remove = mutation.mode == Connection::RespHeaderMutationMode::Remove;
        if (validate_response_header(mutation.name.ptr,
                                     mutation.name.len,
                                     remove ? "" : mutation.value.ptr,
                                     remove ? StrLength{} : mutation.value.len) !=
            HttpHeaderValidation::Ok)
            return false;
        if (out_suppress_default_content_type != nullptr &&
            http_header_name_eq_ci(
                mutation.name.ptr, mutation.name.len.value(), "content-type", 12))
            *out_suppress_default_content_type = remove;
        if (mutation.mode != Connection::RespHeaderMutationMode::Add) {
            // Compact in source order. The write cursor never overtakes the read cursor.
            const auto previous = count;
            count = {};
            for (range_int<0, max_fields.value()> i; i.value() < previous.value();) {
                const auto& field = out[i.index()];
                const bool matched = http_header_name_eq_ci(
                    field.key_data, field.key_len, mutation.name.ptr, mutation.name.len.value());
                if (!matched && !append(field)) return false;
                if (!i.try_set((i + range_constant<1>()).value())) break;
            }
        }
        if (!remove && !append({mutation.name.ptr,
                                mutation.name.len.value(),
                                mutation.value.ptr,
                                mutation.value.len.value()}))
            return false;
        const auto next = mi + range_constant<1>();
        if (next.value() == mutation_count) break;
        if (!mi.try_set(next.value())) return false;
    }
    return count.to(out_count);
}

inline bool response_mutation_survives(const Connection& conn, u32 index) {
    range_int<0, __int128_t{Connection::kMaxRespHeaderMutations} + 1> count;
    range_int<0, Connection::kMaxRespHeaderMutations> current_index;
    if (!count.try_set(conn.resp_header_mutation_count) || !current_index.try_set(index) ||
        current_index.value() >= count.value())
        return false;
    const auto& current = current_index.at(conn.resp_header_mutations);
    if (current.mode == Connection::RespHeaderMutationMode::Remove) return false;
    range_int<0, Connection::kMaxRespHeaderMutations> i;
    if (i.try_set((current_index + range_constant<1>()).value())) {
        while (i.value() < count.value()) {
            const auto& later = i.at(conn.resp_header_mutations);
            if (later.mode != Connection::RespHeaderMutationMode::Add &&
                http_header_name_eq_ci(current.name.ptr,
                                       current.name.len.value(),
                                       later.name.ptr,
                                       later.name.len.value()))
                return false;
            if (!i.try_set((i + range_constant<1>()).value())) break;
        }
    }
    return true;
}

inline bool request_policy_downstream_close_shape(const Connection& conn) {
    return conn.response_policy_id == 0 &&
           conn.request_policy_id == std::to_underlying(RequestPolicyId::Http11FixedStrip) &&
           conn.pending_forward_request_policy_id == 0 && !conn.request_policy_body_pending &&
           conn.req_method == std::to_underlying(LogHttpMethod::Get) &&
           conn.req_body_mode == BodyMode::None && conn.req_body_remaining == 0 &&
           !conn.request_body_fully_buffered && !conn.req_body_streamed && conn.req_keep_alive &&
           conn.req_http_version == std::to_underlying(HttpVersion::Http11) &&
           conn.protocol == ConnProtocol::Http11 && !conn.tls_active && !conn.req_wants_upgrade &&
           !conn.req_client_keep_alive && conn.req_client_connection_close &&
           conn.req_client_connection_close_exact && conn.req_client_connection_count == 1 &&
           conn.response_read_deadline_state == ResponseReadDeadlineState::None &&
           conn.response_read_deadline_profile == ResponseReadDeadlineProfile::None &&
           conn.response_read_deadline_buffering == ForwardResponseBufferingMode::None &&
           conn.resp_header_mutation_count == 0 && conn.resp_header_mutation_pending_count == 0 &&
           !conn.resp_header_mutation_pending_overflow && !conn.resp_header_mutation_overflow;
}

namespace detail {
// Connection options are comma-delimited. Trim only outer OWS and skip empty
// items. Internal whitespace does not split an option into two nominations.
struct ConnectionOptions {
    Http1BufferExtent start{};
    Http1BufferExtent end{};
    Http1BufferExtent pos{};

    [[nodiscard]] bool next(const u8* data, Str* token) {
        pos = scan_header_prefix(
            data, pos, end, [](u8 byte) { return byte == ',' || header_ows(byte); });
        range_int<0, UINT32_MAX> item_start;
        if (!item_start.try_set_at_most(pos, end - range_constant<1>())) return false;
        pos = find_header_byte(data, pos, end, ',');
        const auto item_end = trim_header_end(data, item_start, pos);
        *token = {reinterpret_cast<const char*>(data + item_start.index()),
                  (item_end - item_start).max(range_constant<0>())};
        return true;
    }

    [[nodiscard]] bool nominates(const u8* data, Str name) const {
        auto options = *this;
        Str token;
        while (options.next(data, &token))
            if (http_header_name_eq_ci(token.ptr, token.len.value(), name.ptr, name.len.value()))
                return true;
        return false;
    }
};

struct ForwardField {
    Str raw;
    Str name;
    ConnectionOptions value;
    [[nodiscard]] bool is_connection() const {
        return http_header_name_eq_ci(name.ptr, name.len.value(), "connection", 10);
    }
};

// Scan the entire wire block, including fields beyond the semantic parser's
// retained array. Raw lines include their CRLF so unchanged fields copy exactly.
struct ForwardHeaderCursor {
    Http1BufferExtent length;
    Http1BufferExtent pos{};

    [[nodiscard]] bool line(const u8* data, Str* raw, Http1BufferExtent* end) {
        const auto start = pos;
        if (!end->try_set(simd::scan_header_value(data, start, length))) return false;
        constexpr auto one = range_constant<1>();
        range_int<1, UINT32_MAX> lf;
        if (!lf.try_set_at_most(*end + one, length - one) || data[lf.index()] != '\n' ||
            !pos.try_set_at_most(lf + one, length))
            return false;
        const auto slot = start.min(range_constant<UINT32_MAX - 1>());
        *raw = {reinterpret_cast<const char*>(data + slot.index()),
                (pos - start).max(range_constant<0>())};
        return true;
    }

    [[nodiscard]] bool field(const u8* data, ForwardField* out) {
        const auto start = pos;
        Http1BufferExtent end;
        if (!line(data, &out->raw, &end)) return false;
        const auto colon = find_header_byte(data, start, end, ':');
        if (colon == end.value()) return false;
        const auto name_end = trim_header_end(data, start, colon);
        out->name = {out->raw.ptr, (name_end - start).max(range_constant<0>())};
        const auto value = (colon + range_constant<1>()).min(end);
        out->value = {value, end, value};
        return true;
    }
};

// True selects the staged send. Otherwise the caller forwards the upstream
// buffer, with an in-place rewrite when the first Connection value fits.
[[nodiscard]] inline bool stage_drain_close(SliceBuffer& upstream,
                                            SliceBuffer& send,
                                            Http1BufferExtent header,
                                            Http1BufferExtent body) {
    constexpr auto two = range_constant<2>();
    constexpr auto zero = range_constant<0>();
    const auto* data = upstream.data();
    auto* bytes = const_cast<u8*>(data);
    if (header < 4 || header + body > upstream.len() ||
        __builtin_memcmp(data + (header - range_constant<4>()).max(zero).index(), "\r\n\r\n", 4) !=
            0)
        return false;
    const auto blank = (header - two).max(zero);
    ForwardHeaderCursor cursor{header};
    Str status;
    Http1BufferExtent end;
    if (!cursor.line(data, &status, &end)) return false;
    while (cursor.pos < blank.value()) {
        ForwardField field;
        if (!cursor.field(data, &field)) return false;
        if (!field.is_connection()) continue;
        const auto& value = field.value;
        auto start = value.start;
        range_int<0, UINT32_MAX> slot;
        const auto last = value.end - range_constant<1>();
        while (slot.try_set_at_most(start, last) && bytes[slot.index()] == ' ')
            start = (slot + range_constant<1>()).min(value.end);
        constexpr auto close_size = range_constant<5>();
        range_int<0, UINT32_MAX> close_start;
        if (!close_start.try_set_at_most(start, value.end - close_size)) break;
        __builtin_memcpy(bytes + close_start.index(), "close", close_size.to_u64());
        range_int<0, UINT32_MAX> padding_start;
        if (padding_start.try_set_at_most(close_start + close_size, last)) {
            const auto padding = (value.end - padding_start).max(zero);
            __builtin_memset(bytes + padding_start.index(), ' ', padding.to_u64());
        }
        return false;
    }

    static constexpr char close_line[] = "Connection: close\r\n";
    constexpr auto extra = range_constant<sizeof(close_line) - 1>();
    if (header + extra + body > send.capacity()) return false;
    send.reset();
    send.append_up_to_capacity(data, blank.value());
    send.append_up_to_capacity(reinterpret_cast<const u8*>(close_line), extra.value());
    send.append_up_to_capacity(data + blank.index(), (two + body).value());
    return true;
}
}  // namespace detail

// Serialize only the rewritten upstream HTTP/1 header block into dedicated,
// response-lifetime storage. The original upstream buffer (including its body)
// stays untouched and is streamed after this header send completes.
inline bool build_h1_forward_response_headers(Connection& conn,
                                              u32 header_len,
                                              bool draining,
                                              bool force_connection_close) {
    if ((conn.resp_header_mutation_count == 0 && !force_connection_close) ||
        conn.resp_header_mutation_overflow ||
        conn.resp_header_mutation_count > Connection::kMaxRespHeaderMutations ||
        !conn.response_header_buf.valid() || header_len < 4 ||
        header_len > conn.upstream_recv_buf.len())
        return false;

    // Compile-time validation cannot see request-derived values. Validate the
    // committed runtime log before writing any bytes so malformed values fail
    // closed without leaving a partially serialized header block.
    for (u32 i = 0; i < conn.resp_header_mutation_count; i++) {
        const auto& mutation = conn.resp_header_mutations[i];
        const bool remove = mutation.mode == Connection::RespHeaderMutationMode::Remove;
        // ReservedKey includes Content-Length and Transfer-Encoding. Reject
        // those mutations before serialization so the upstream framing parsed
        // into resp_body_mode remains the sole downstream framing authority.
        // Once a 101 is accepted the runtime will enter the raw upgrade
        // tunnel. Do not allow mutations to rewrite its required Connection
        // nomination or negotiated upgrade/WebSocket handshake fields after
        // tunnel mode was chosen from the original upstream response.
        if (conn.resp_status == 101 &&
            (http_header_name_eq_ci(
                 mutation.name.ptr, mutation.name.len.value(), "connection", 10) ||
             http_header_name_eq_ci(mutation.name.ptr, mutation.name.len.value(), "upgrade", 7) ||
             http_header_name_eq_ci(
                 mutation.name.ptr, mutation.name.len.value(), "sec-websocket-protocol", 22) ||
             http_header_name_eq_ci(
                 mutation.name.ptr, mutation.name.len.value(), "sec-websocket-extensions", 24) ||
             http_header_name_eq_ci(
                 mutation.name.ptr, mutation.name.len.value(), "sec-websocket-accept", 20)))
            return false;
        if (validate_response_header(mutation.name.ptr,
                                     mutation.name.len,
                                     remove ? "" : mutation.value.ptr,
                                     remove ? StrLength{} : mutation.value.len) !=
            HttpHeaderValidation::Ok)
            return false;
    }

    const auto length = range_int{header_len};
    const auto* data = conn.upstream_recv_buf.data();
    const auto end = (length - range_constant<2>()).max(range_constant<0>());
    if (data[end.index()] != '\r' || data[(end + range_constant<1>()).index()] != '\n')
        return false;
    detail::ForwardHeaderCursor fields{end};
    Str status;
    Http1BufferExtent status_end;
    if (!fields.line(data, &status, &status_end)) return false;

    // Most responses have zero or one Connection field. Retain the first
    // value and rescan only the suffix containing additional nominations.
    detail::ConnectionOptions first;
    bool has_first = false;
    auto extra = fields;
    extra.pos = end;
    auto scan = fields;
    while (scan.pos < end.value()) {
        const auto before = scan;
        detail::ForwardField field;
        if (!scan.field(data, &field)) return false;
        if (conn.resp_status == 101 || !field.is_connection()) continue;
        if (!has_first) {
            first = field.value;
            has_first = true;
        } else if (extra.pos == end.value()) {
            extra = before;
        }
    }
    auto upstream_connection_nominates = [&](Str name) {
        if (has_first && first.nominates(data, name)) return true;
        auto cursor = extra;
        while (cursor.pos < end.value()) {
            detail::ForwardField field;
            if (!cursor.field(data, &field)) return false;
            if (field.is_connection() && field.value.nominates(data, name)) return true;
        }
        return false;
    };
    const bool nominated_framing = upstream_connection_nominates(lit_str("content-length")) ||
                                   upstream_connection_nominates(lit_str("transfer-encoding"));
    auto write = [&](const void* src, i64 len) {
        return range_int{conn.response_header_buf.write(src, len)} == len;
    };
    auto base_suppressed = [&](const char* name, i64 name_len) {
        const bool framing = http_header_name_eq_ci(name, name_len, "content-length", 14) ||
                             http_header_name_eq_ci(name, name_len, "transfer-encoding", 17);
        // Even a malformed upstream Connection nomination must not strip the
        // field that frames the already-parsed body. Preserve that field and
        // force downstream close below so the message stays self-delimiting.
        if (framing) return false;
        if ((draining || force_connection_close || nominated_framing) &&
            http_header_name_eq_ci(name, name_len, "connection", 10))
            return true;
        if (upstream_connection_nominates({name, name_len})) return true;
        for (u32 i = 0; i < conn.resp_header_mutation_count; i++) {
            const auto& mutation = conn.resp_header_mutations[i];
            if (mutation.mode != Connection::RespHeaderMutationMode::Add &&
                http_header_name_eq_ci(
                    name, name_len, mutation.name.ptr, mutation.name.len.value()))
                return true;
        }
        return false;
    };
    auto nominated_mutation = [&](Str token) {
        for (u32 i = 0; i < conn.resp_header_mutation_count; i++) {
            const auto& mutation = conn.resp_header_mutations[i];
            // A final Remove has no emitted mutation, but it still removes the
            // upstream field named by this Connection option. Strip that stale
            // nomination along with nominations for surviving Set/Add entries.
            if (mutation.mode != Connection::RespHeaderMutationMode::Remove &&
                !response_mutation_survives(conn, i))
                continue;
            if (http_header_name_eq_ci(
                    token.ptr, token.len.value(), mutation.name.ptr, mutation.name.len.value()))
                return true;
        }
        return false;
    };
    auto write_connection = [&](const detail::ForwardField& field) {
        auto options = field.value;
        Str token;
        while (options.next(data, &token)) {
            if (!nominated_mutation(token)) continue;
            // Only normalize separators if the list actually needs editing.
            options = field.value;
            bool emitted = false;
            while (options.next(data, &token)) {
                if (nominated_mutation(token)) continue;
                const auto prefix = emitted ? lit_str(", ") : lit_str("Connection: ");
                if (!write(prefix.ptr, prefix.len.value()) || !write(token.ptr, token.len.value()))
                    return false;
                emitted = true;
            }
            return !emitted || write("\r\n", 2);
        }
        return write(field.raw.ptr, field.raw.len.value());
    };

    conn.response_header_buf.reset();
    if (!write(status.ptr, status.len.value())) return false;
    while (fields.pos < end.value()) {
        detail::ForwardField field;
        if (!fields.field(data, &field)) return false;
        if (base_suppressed(field.name.ptr, field.name.len.value())) continue;
        if (field.is_connection()) {
            if (!write_connection(field)) return false;
        } else if (!write(field.raw.ptr, field.raw.len.value())) {
            return false;
        }
    }

    static const char kColonSpace[] = ": ";
    static const char kCrLf[] = "\r\n";
    for (u32 i = 0; i < conn.resp_header_mutation_count; i++) {
        if (!response_mutation_survives(conn, i)) continue;
        const auto& mutation = conn.resp_header_mutations[i];
        if (!write(mutation.name.ptr, mutation.name.len.value()) || !write(kColonSpace, 2) ||
            !write(mutation.value.ptr, mutation.value.len.value()) || !write(kCrLf, 2))
            return false;
    }
    static const char kConnectionClose[] = "Connection: close\r\n";
    if (nominated_framing) conn.keep_alive = false;
    if ((draining || force_connection_close || nominated_framing) &&
        !write(kConnectionClose, sizeof(kConnectionClose) - 1))
        return false;
    return write(kCrLf, 2);
}

template <typename Loop>
void handle_jit_outcome(Loop* loop,
                        Connection& conn,
                        JitDispatchOutcome outcome,
                        jit::HandlerFn fn,
                        bool keep_alive,
                        const RouteEntry* selected_route) {
    if (outcome.kind != JitDispatchOutcome::Kind::TimerYield) {
        if (auto* passwords = request_password_gateway(loop)) passwords->cancel(conn.id);
    }
    if (selected_route != nullptr &&
        selected_route->forward_preflight_mode == ForwardPreflightMode::AfterCanonicalSelection) {
        const RouteConfig* config = conn.request_config.config_ptr();
        if (!deferred_canonical_selection_route_is_valid(conn, selected_route, config, fn) ||
            !deferred_canonical_selection_state_is_neutral(conn)) {
            loop->close_conn(conn);
            return;
        }
        if (outcome.kind == JitDispatchOutcome::Kind::Redirect) {
            if (config == nullptr ||
                !config->redirect_policy_id_is_valid(outcome.redirect_policy_id)) {
                loop->close_conn(conn);
                return;
            }
        } else if (outcome.kind == JitDispatchOutcome::Kind::Forward) {
            if (outcome.policy_bundle_id != selected_route->preflight_forward_policy_bundle_id) {
                loop->close_conn(conn);
                return;
            }
            if (!prepare_response_read_deadline_preflight_for_mode(
                    loop,
                    conn,
                    selected_route,
                    config,
                    ForwardPreflightMode::AfterCanonicalSelection))
                return;
        } else {
            loop->close_conn(conn);
            return;
        }
    }
    if (selected_route != nullptr && selected_route->forward_preflight_mode ==
                                         ForwardPreflightMode::AfterRequestFramingSelection) {
        const RouteConfig* config = conn.request_config.config_ptr();
        if (!deferred_request_framing_selection_route_is_valid(conn, selected_route, config, fn) ||
            !deferred_canonical_selection_state_is_neutral(conn) ||
            !deferred_request_framing_selection_outcome_is_valid(conn, *selected_route, outcome)) {
            loop->close_conn(conn);
            return;
        }
        if (!prepare_response_read_deadline_preflight_for_mode(
                loop,
                conn,
                selected_route,
                config,
                ForwardPreflightMode::AfterRequestFramingSelection))
            return;
    }
    if (conn.response_read_deadline_state == ResponseReadDeadlineState::Preflight &&
        outcome.kind != JitDispatchOutcome::Kind::Forward) {
        loop->close_conn(conn);
        return;
    }
    switch (outcome.kind) {
        case JitDispatchOutcome::Kind::ReturnStatus: {
            conn.pending_handler_fn = nullptr;
            conn.resp_status = outcome.status_code;
            const bool is_head = conn.req_method == std::to_underlying(LogHttpMethod::Head);
            const bool effective_keep_alive =
                ordinary_local_response_may_persist(loop, conn, keep_alive);
            conn.keep_alive = effective_keep_alive;
            // ABI: upstream_id is a 1-based index into the pinned
            // route config's response_bodies table (0 = use default
            // status-reason body). Out-of-range indices fall back to
            // the default rather than rendering garbage.
            const RouteConfig* cfg = conn.request_config.config_ptr();
            if (outcome.response_body_idx == 0xffffu) {
                constexpr auto kMaxHeaders = (range_constant<RouteConfig::kMaxHeadersPerSet>() +
                                              range_constant<Connection::kMaxRespHeaderMutations>())
                                                 .to<decltype(Connection::local_response_size)>();
                ResponseHeaderKV headers[kMaxHeaders];
                u32 count = 0;
                bool suppress_type = false;
                u32 physical_body_len = 0;
                const bool ok = conn.jit_response_body_valid &&
                                conn.jit_response_body.len.to(&physical_body_len) &&
                                collect_effective_response_headers(conn,
                                                                   cfg,
                                                                   outcome.response_headers_idx,
                                                                   headers,
                                                                   kMaxHeaders,
                                                                   &count,
                                                                   &suppress_type) &&
                                format_h1_response_with_optional_compression(
                                    conn,
                                    outcome.status_code,
                                    conn.jit_response_body.ptr,
                                    physical_body_len,
                                    headers,
                                    count,
                                    effective_keep_alive,
                                    false,
                                    suppress_type,
                                    conn.jit_response_head,
                                    is_head,
                                    ordinary_local_response_version(conn));
                if (!ok) {
                    conn.resp_status = 500;
                    conn.keep_alive = false;
                    format_static_response(
                        conn, 500, false, is_head, ordinary_local_response_version(conn));
                }
                release_completed_jit_json(conn);
                conn.transition_to_sending(&on_response_sent<Loop>);
                send_terminal_response(loop, conn);
                return;
            }
            const bool has_body = outcome.response_body_idx != 0 && cfg != nullptr &&
                                  outcome.response_body_idx <= cfg->response_body_count;
            const bool segmented_body =
                has_body && outcome.status_code >= 200 && outcome.status_code != 204 &&
                outcome.status_code != 205 && outcome.status_code != 304 &&
                cfg->response_bodies[range_int{outcome.response_body_idx}.template to<i64>() - 1]
                        .len > RouteConfig::kResponseBodyPoolBytes;
            bool direct_file_body = false;
            // io_uring can send a sealed memfd after the header completes. Keep
            // the segmented formatter header-only for every large body; this
            // flag only decides whether the later prefix copy is unnecessary.
            if constexpr (requires(Loop* candidate, Connection& c) {
                              candidate->submit_send_file(c, 0, 0u, 0u);
                          }) {
                if (segmented_body && !is_head && !conn.tls_active) {
                    const auto& body =
                        cfg->response_bodies
                            [range_int{outcome.response_body_idx}.template to<i64>() - 1];
                    direct_file_body = body.data != nullptr && body.file_fd() >= 0;
                }
            }
            const bool has_header_set =
                outcome.response_headers_idx != 0 && cfg != nullptr &&
                outcome.response_headers_idx <= cfg->response_header_set_count;
            constexpr u32 kMaxEffectiveHeaders =
                (range_constant<RouteConfig::kMaxHeadersPerSet>() +
                 range_constant<Connection::kMaxRespHeaderMutations>())
                    .to<decltype(Connection::local_response_size)>();
            ResponseHeaderKV kvs[kMaxEffectiveHeaders];
            u32 header_count = 0;
            bool suppress_default_content_type = false;
            if (!collect_effective_response_headers(conn,
                                                    cfg,
                                                    outcome.response_headers_idx,
                                                    kvs,
                                                    kMaxEffectiveHeaders,
                                                    &header_count,
                                                    &suppress_default_content_type)) {
                conn.resp_status = 500;
                conn.keep_alive = false;
                format_static_response(
                    conn, 500, false, is_head, ordinary_local_response_version(conn));
                release_completed_jit_json(conn);
                conn.transition_to_sending(&on_response_sent<Loop>);
                send_terminal_response(loop, conn);
                return;
            }
            // Distinguish "user didn't supply a body" (body_idx == 0)
            // from "user supplied one but it's out of range" (a config
            // mismatch). The latter falls back to the reason-phrase
            // default so the response still has a representative body
            // — matches the no-headers path's documented behavior of
            // falling back rather than rendering garbage.
            const bool body_idx_invalid = outcome.response_body_idx != 0 && !has_body;
            bool response_formatted = true;
            if (has_header_set || header_count != 0 || suppress_default_content_type) {
                const char* body_data = nullptr;
                u32 body_len = 0;
                bool body_is_fallback = false;
                if (has_body) {
                    const auto& body =
                        cfg->response_bodies
                            [range_int{outcome.response_body_idx}.template to<i64>() - 1];
                    body_data = body.data;
                    body_len = body.len;
                } else if (body_idx_invalid || !has_header_set) {
                    // A status-only response that gained runtime headers, or
                    // an out-of-range body_idx, still uses the default
                    // reason-phrase body just like the no-headers path. Flag it
                    // so the formatter suppresses the default
                    // Content-Type (format_static_response doesn't
                    // advertise one for reason-phrase bodies either).
                    const char* reason = status_reason(outcome.status_code);
                    Http1BufferExtent reason_len;
                    body_data = reason;
                    if (!reason_len.try_set(reason ? __builtin_strlen(reason) : 0) ||
                        !reason_len.to(&body_len))
                        body_len = 0;
                    body_is_fallback = true;
                }
                response_formatted = format_h1_response_with_optional_compression(
                    conn,
                    outcome.status_code,
                    body_data,
                    body_len,
                    kvs,
                    header_count,
                    effective_keep_alive,
                    body_is_fallback,
                    suppress_default_content_type,
                    segmented_body || is_head,
                    is_head,
                    ordinary_local_response_version(conn));
            } else if (has_body) {
                const auto& body =
                    cfg->response_bodies[range_int{outcome.response_body_idx}.template to<i64>() -
                                         1];
                response_formatted = format_h1_response_with_optional_compression(
                    conn,
                    outcome.status_code,
                    body.data,
                    body.len,
                    nullptr,
                    0,
                    effective_keep_alive,
                    false,
                    false,
                    segmented_body || is_head,
                    is_head,
                    ordinary_local_response_version(conn));
            } else {
                format_static_response(conn,
                                       outcome.status_code,
                                       effective_keep_alive,
                                       is_head,
                                       ordinary_local_response_version(conn));
            }
            if (segmented_body && response_formatted && !is_head) {
                const auto& body =
                    cfg->response_bodies[range_int{outcome.response_body_idx}.template to<i64>() -
                                         1];
                const auto body_length = range_int{body.len};
                const auto writable = range_int{direct_file_body ? 0 : conn.send_buf.write_avail()};
                const auto prefix = body_length.min(writable);
                conn.local_response_size =
                    wrap_seq<RingSeqTag>(range_int{conn.send_buf.len()}
                                             .template to<decltype(conn.local_response_size)>())
                        .next(range_int{body.len}.template to<decltype(conn.local_response_size)>())
                        .raw();
                const auto* body_bytes = reinterpret_cast<const u8*>(body.data);
                conn.send_buf.append_up_to_capacity(body_bytes, prefix.value());
                const auto remaining = (body_length - prefix).max(range_constant<0>());
                range_int<0, UINT32_MAX> start;
                const auto* cursor = start.try_set(prefix.value()) ? body_bytes + start.index()
                                                                   : body_bytes + prefix.index();
                conn.local_body_cursor = View::Borrowed::from(cursor, remaining.value());
                conn.local_body_remaining =
                    remaining.template to<decltype(conn.local_body_remaining)>();
                conn.local_body_base = View::Borrowed::from(body_bytes, body.len);
                conn.local_body_file_fd = body.file_fd();
            }
            release_completed_jit_json(conn);
            conn.transition_to_sending(&on_response_sent<Loop>);
            send_terminal_response(loop, conn);
            return;
        }
        case JitDispatchOutcome::Kind::Redirect: {
            // Redirects are local responses: resolve only against the pinned
            // request config and publish a complete response before any
            // request-policy or upstream path can run. Unsupported input uses
            // the existing exact 400/close fallback.
            conn.pending_handler_fn = nullptr;
            const RouteConfig* config = conn.request_config.config_ptr();
            if (config == nullptr ||
                !config->redirect_policy_id_is_valid(outcome.redirect_policy_id)) {
                reject_response_policy(loop, conn);
                return;
            }
            if (!stage_redirect_response(conn, *config, outcome.redirect_policy_id)) {
                reject_response_policy(loop, conn);
                return;
            }
            conn.resp_status =
                config
                    ->redirect_policies[range_int{outcome.redirect_policy_id}.template to<i64>() -
                                        1]
                    .status_code;
            conn.keep_alive = false;
            release_completed_jit_json(conn);
            conn.transition_to_sending(&on_response_sent<Loop>);
            send_terminal_response(loop, conn);
            return;
        }
        case JitDispatchOutcome::Kind::TimerYield: {
            // Stash fn + next_state so the resume path can re-enter the
            // handler with ctx.state = handler_state. Slots stay clear —
            // no recv/send in flight while sleeping. Delegates to the
            // loop's schedule_yield_timer: ms precision on both backends
            // (IORING_OP_TIMEOUT on io_uring, one-shot timerfd + min-heap
            // on epoll).
            conn.pending_handler_fn = fn;
            conn.handler_state = outcome.next_state;
            conn.pending_yield_kind = jit::YieldKind::Timer;
            conn.transition_to_exec_handler_wait();
            if (loop->schedule_yield_timer(conn, outcome.timer_ms)) return;
            if (auto* passwords = request_password_gateway(loop)) passwords->cancel(conn.id);
            // Couldn't schedule faithfully (SQ / heap catastrophically
            // pressured AND wait too long for the wheel fallback). Fail
            // the request rather than resume early and silently violate
            // wait(ms) semantics.
            conn.pending_handler_fn = nullptr;
            conn.resp_status = 500;
            format_static_response(conn,
                                   500,
                                   /*keep_alive=*/false,
                                   conn.req_method == std::to_underlying(LogHttpMethod::Head),
                                   ordinary_local_response_version(conn));
            conn.keep_alive = false;
            conn.transition_to_sending(&on_response_sent<Loop>);
            // schedule_yield_timer already called timer.remove(&conn);
            // re-arm keepalive before the send so a stalled response
            // (client backpressure) can't leak the slot indefinitely.
            // on_response_sent's normal dispatch refresh would eventually
            // cover it, but only if the Send CQE arrives.
            loop->timer.add(&conn, loop->keepalive_timeout);
            send_terminal_response(loop, conn);
            return;
        }
        case JitDispatchOutcome::Kind::EventYield: {
            const auto contract = jit::yield_contract(outcome.yield_kind, outcome.timer_ms);
            conn.pending_handler_fn = fn;
            conn.handler_state = outcome.next_state;
            conn.pending_yield_kind = outcome.yield_kind;
            conn.transition_to_exec_handler_wait();
            auto send_bad_gateway = [&](bool ordinary_local_error = false) {
                conn.pending_handler_fn = nullptr;
                conn.resp_status = kStatusBadGateway;
                format_static_response(conn,
                                       502,
                                       /*keep_alive=*/false,
                                       conn.req_method == std::to_underlying(LogHttpMethod::Head),
                                       ordinary_local_error ? ordinary_local_response_version(conn)
                                                            : HttpVersion::Http11);
                conn.keep_alive = false;
                conn.transition_to_sending(&on_response_sent<Loop>);
                send_terminal_response(loop, conn);
            };
            auto send_internal_error = [&]() {
                // A failed io_uring TLS send may already have closed and reset
                // the connection. Do not format into buffers belonging to its
                // reclaimed slot or attempt a second response.
                if (conn.fd < 0) return;
                conn.pending_handler_fn = nullptr;
                conn.resp_status = 500;
                format_static_response(conn,
                                       500,
                                       /*keep_alive=*/false,
                                       conn.req_method == std::to_underlying(LogHttpMethod::Head),
                                       ordinary_local_response_version(conn));
                conn.keep_alive = false;
                conn.transition_to_sending(&on_response_sent<Loop>);
                send_terminal_response(loop, conn);
            };
            auto upstream_target_matches = [&]() {
                if (conn.upstream_fd < 0) return false;
                if (outcome.timer_ms == 0) return true;
                u16 upstream_index = 0;
                return (range_int{outcome.timer_ms} - range_int<1, 2>{}).to(&upstream_index) &&
                       conn.upstream_idx == upstream_index;
            };
            if constexpr (requires { Loop::kSupportsEventYieldResume; }) {
                if (!Loop::kSupportsEventYieldResume) {
                    send_internal_error();
                    return;
                }
            }
            if (contract.primary == jit::YieldArm::DownstreamSend) {
                if (conn.send_buf.len() == 0) {
                    // Zero bytes complete without a syscall, but wait remains
                    // an event-loop boundary rather than recursive execution.
                    if constexpr (requires { loop->defer_jit_handler(conn); }) {
                        loop->defer_jit_handler(conn);
                    } else {
                        send_internal_error();
                    }
                    return;
                }
                conn.transition_to_sending(&on_jit_wait_send_sent<Loop>);
                if (!client_send(loop, conn, conn.send_buf.data(), conn.send_buf.len())) {
                    // The send couldn't be queued (io_uring add_send returns
                    // false under SQ pressure), so no Send completion will ever
                    // arrive to call on_jit_wait_send_sent and resume the
                    // handler. Fail closed like the other event-yield arms whose
                    // submit_* couldn't be started, rather than leaving
                    // pending_handler_fn parked until keepalive.
                    send_internal_error();
                    return;
                }
                if constexpr (requires(Loop* lp, Connection& c) { lp->pause_recv(c); }) {
                    if (!loop->pause_recv(conn)) {
                        loop->close_conn(conn);
                        return;
                    }
                } else if constexpr (requires(Loop* lp, u32 conn_id) {
                                         lp->backend.pause_recv(conn_id, true);
                                     }) {
                    loop->backend.pause_recv(conn.id, true);
                } else if constexpr (requires(Loop* lp, u32 conn_id) {
                                         lp->backend.pause_recv(conn_id);
                                     }) {
                    loop->backend.pause_recv(conn.id);
                }
                return;
            } else if (contract.primary == jit::YieldArm::UpstreamConnect &&
                       outcome.timer_ms != 0) {
                const RouteConfig* config = conn.request_config.config_ptr();
                const auto upstream_id = (range_int{outcome.timer_ms} - range_constant<1>())
                                             .max(range_constant<0>())
                                             .to<decltype(config->upstream_count)>();
                range_int<0, RouteConfig::kMaxUpstreams> checked_upstream_id;
                if (!config || upstream_id >= config->upstream_count ||
                    !checked_upstream_id.try_set(upstream_id)) {
                    send_bad_gateway(/*ordinary_local_error=*/true);
                    return;
                }
                const u16 kUpstreamId = checked_upstream_id.to<u16>();
                const auto& target = config->upstreams[kUpstreamId];
                bool live_dns_wait = false;
                if constexpr (requires { loop->live_dns_target(config, upstream_id); })
                    live_dns_wait = loop->live_dns_target(config, upstream_id);
                const u64 kStartUs = monotonic_us();
                const bool kCanConnect =
                    !live_dns_wait &&
                    ((target.failover_mask == 0 && !target.hc_require_initial_success) ||
                     current_health_generation(loop, config)) &&
                    !target.http2 && !(target.tls.enabled && conn.req_wants_upgrade) &&
                    target.addr_count <= UpstreamTarget::kMaxBackends;
                const auto kBackend =
                    !kCanConnect ? target.addr_count
                    : target.failover_mask != 0
                        ? select_strict_backend(
                              target,
                              kUpstreamId,
                              kStartUs,
                              (~ModularBits{failover_eligible(target, kUpstreamId, kStartUs)})
                                  .bits())
                    : target.minimum_healthy_weight_percent != 0
                        ? select_strict_backend(target, kUpstreamId, kStartUs, 0)
                        : select_backend(kUpstreamId,
                                         target.addr_count,
                                         kStartUs,
                                         target.weights,
                                         false,
                                         0,
                                         &target);
                detail::BackendSlot selected_backend;
                if (kBackend >= target.addr_count || !selected_backend.try_set(kBackend)) {
                    conn.pending_handler_fn = nullptr;
                    conn.resp_status = 503;
                    format_static_response(conn,
                                           503,
                                           false,
                                           http1_request_is_head(conn),
                                           ordinary_local_response_version(conn));
                    conn.keep_alive = false;
                    conn.transition_to_sending(&on_response_sent<Loop>);
                    send_terminal_response(loop, conn);
                    return;
                }
                const i32 kUpstreamFd = UpstreamPool::create_socket();
                if (kUpstreamFd < 0) {
                    conn.release_backend_active();
                    send_bad_gateway();
                    return;
                }
                if (conn.upstream_fd >= 0) {
                    detach_upstream_close(loop, conn);
                    conn.upstream_idx = 0;
                }
                conn.upstream_fd = kUpstreamFd;
                conn.upstream_idx = kUpstreamId;
                conn.upstream_start_us = kStartUs;
                conn.upstream_backend_idx = selected_backend.to<u8>();
                if (!loop->submit_connect(
                        conn, &target.addrs[kBackend], sizeof(target.addrs[kBackend]))) {
                    detach_upstream_close(loop, conn);
                    conn.upstream_idx = 0;
                    send_bad_gateway();
                    return;
                }
            } else if (contract.primary == jit::YieldArm::UpstreamSend) {
                if (upstream_target_matches()) {
                    if (!loop->submit_send_upstream(
                            conn, conn.recv_buf.data(), conn.recv_buf.len())) {
                        send_bad_gateway();
                        return;
                    }
                } else {
                    send_bad_gateway(/*ordinary_local_error=*/true);
                    return;
                }
            } else if (contract.primary == jit::YieldArm::UpstreamRecv) {
                if (upstream_target_matches()) {
                    if (!loop->submit_recv_upstream(conn)) {
                        send_bad_gateway();
                        return;
                    }
                } else {
                    send_bad_gateway(/*ordinary_local_error=*/true);
                    return;
                }
            }
            const bool waits_downstream_recv = contract.primary == jit::YieldArm::DownstreamRecv;
            if (!waits_downstream_recv) {
                if constexpr (requires(Loop* lp, u32 conn_id) {
                                  lp->backend.pause_recv(conn_id);
                              }) {
                    loop->backend.pause_recv(conn.id);
                }
            }
            if (contract.secondary == jit::YieldArm::Timer &&
                !loop->schedule_yield_timer(conn, outcome.timer_ms)) {
                loop->timer.refresh(&conn, loop->keepalive_timeout);
                send_internal_error();
                return;
            }
            auto disarm_yield_timer = [&]() {
                if constexpr (requires(Loop* lp, Connection& c) { lp->disarm_yield_timer(c); }) {
                    loop->disarm_yield_timer(conn);
                } else {
                    conn.yield_armed = false;
                }
            };
            if (waits_downstream_recv && conn.recv_pause_cancel_pending) {
                conn.recv_pause_rearm_pending = true;
            }
            if (waits_downstream_recv && conn.fd >= 0 && !conn.recv_armed) {
                if (!loop->submit_recv(conn)) {
                    if (conn.yield_armed) {
                        disarm_yield_timer();
                        loop->timer.refresh(&conn, loop->keepalive_timeout);
                    }
                    send_internal_error();
                    return;
                }
            }
            // io_uring keeps the multishot downstream recv armed across upstream
            // waits so client FINs / pipelined bytes still surface a Recv CQE
            // (handled by the mid-yield dispatch branch). A preceding non-empty
            // wait(downstream.send()) cancels that recv via pause_recv; calling
            // submit_recv here re-arms it when the cancel has already drained,
            // or marks recv_pause_rearm_pending so the in-flight cancel
            // completion re-arms — covering both Send/cancel CQE orderings. It
            // is a no-op when recv is still armed (the normal upstream-wait
            // case). Gated to the io_uring loop via the pause_recv(conn)
            // member; epoll deliberately masks EPOLLIN for these waits above.
            if constexpr (requires(Loop* lp, Connection& c) { lp->pause_recv(c); }) {
                if (contract.requires_target() && conn.fd >= 0 && !conn.recv_paused_for_send) {
                    // Best-effort: under SQ pressure the upstream op or
                    // keepalive still bounds the wait, so a missed FIN detector
                    // must not fail the in-flight upstream request.
                    loop->submit_recv(conn);
                }
            }
            return;
        }
        case JitDispatchOutcome::Kind::Forward: {
            if (conn.req_path_overridden && !forward_target_valid(conn.req_path_override)) {
                reject_request_policy(loop, conn);
                return;
            }
#if RUT_ENABLE_WEBSOCKET
            if (selected_route != nullptr && selected_route->ws_terminate &&
                (selected_route->action != RouteAction::JitHandler ||
                 selected_route->fn == nullptr ||
                 outcome.upstream_id != selected_route->upstream_id)) {
                loop->close_conn(conn);
                return;
            }
            if (!ws_prepare_handshake_before_forward(loop, conn)) return;
#endif
            if (!forward_load_balance_valid(conn.forward_load_balance)) {
                loop->close_conn(conn);
                return;
            }
            const bool live_dns_resumed = conn.pending_handler_fn != nullptr;
            conn.pending_handler_fn = nullptr;
            // Resolve upstream by id against the config pinned at
            // on_header_received. Reading loop->config_ptr here would
            // pick up a post-swap config whose upstream table doesn't
            // match the indexing the handler compiled against.
            const u16 original_outcome_response_policy_id = outcome.response_policy_id;
            const u16 original_outcome_failure_policy_id = outcome.failure_policy_id;
            const u16 original_outcome_timeout_failure_policy_id =
                outcome.timeout_failure_policy_id;
            const RouteConfig* config = conn.request_config.config_ptr();
            conn.set_live_dns_pinned(false);
            bool live_dns_target = false;
            if constexpr (requires { loop->live_dns_target(config, outcome.upstream_id); })
                live_dns_target = loop->live_dns_target(config, outcome.upstream_id);
            if (live_dns_target) {
                const bool restricted =
                    conn.protocol != ConnProtocol::Http11 || conn.tls_active ||
                    conn.req_wants_upgrade || live_dns_resumed || conn.is_ws_terminate_route ||
                    conn.req_path_overridden || conn.req_header_override_count ||
                    outcome.request_policy_id || outcome.policy_bundle_id ||
                    outcome.response_policy_id || outcome.failure_policy_id ||
                    outcome.timeout_failure_policy_id || outcome.response_read_timeout_seconds;
                bool ready = !restricted;
                if (ready)
                    if constexpr (requires {
                                      loop->pin_live_dns(conn, config, outcome.upstream_id);
                                  })
                        ready = loop->pin_live_dns(conn, config, outcome.upstream_id);
                if (!ready) {
                    conn.resp_status = 503;
                    format_static_response(conn,
                                           503,
                                           false,
                                           http1_request_is_head(conn),
                                           ordinary_local_response_version(conn));
                    conn.keep_alive = false;
                    conn.transition_to_sending(&on_response_sent<Loop>);
                    send_terminal_response(loop, conn);
                    return;
                }
                conn.http_cache_ttl = 0;
                conn.set_live_dns_pinned(true);
            }
            u16 forward_response_policy_id = outcome.response_policy_id;
            u16 forward_failure_policy_id = outcome.failure_policy_id;
            u16 forward_timeout_failure_policy_id = outcome.timeout_failure_policy_id;
            ForwardResponseBufferingMode forward_response_buffering =
                ForwardResponseBufferingMode::None;
            bool strict_pipeline_successor = false;
            u16 strict_pipeline_successor_route_index = 0xffffu;
            if (outcome.policy_bundle_id != 0) {
                if (config == nullptr ||
                    !config->policy_bundle_id_is_valid(outcome.policy_bundle_id)) {
                    loop->close_conn(conn);
                    return;
                }
                const auto& bundle =
                    config->policy_bundles[range_int{outcome.policy_bundle_id}.template to<i64>() -
                                           1];
                forward_response_policy_id = bundle.response_policy_id;
                forward_failure_policy_id = bundle.failure_policy_id;
                forward_timeout_failure_policy_id = bundle.timeout_failure_policy_id;
                outcome.response_read_timeout_seconds = bundle.response_read_timeout_seconds;
                forward_response_buffering = bundle.response_buffering;
            }
            const bool complete_content_length_buffering =
                forward_response_buffering_uses_content_length_machinery(
                    forward_response_buffering);
            bool staged_fixed_head_continuation = false;
            bool fixed_upload_head_admitted = false;
            bool fixed_upload_head_initial_phase = false;
            bool tls_complete_get_deadline_outcome_valid = false;
            if (outcome.response_read_timeout_seconds != 0) {
                const bool loop_supports_deadline = [] {
                    if constexpr (requires { Loop::kSupportsExplicitFirstResponseDeadline; })
                        return Loop::kSupportsExplicitFirstResponseDeadline;
                    return false;
                }();
                const bool target_valid =
                    config != nullptr && outcome.upstream_id < config->upstream_count &&
                    config->upstreams[outcome.upstream_id].addr_count == 1 &&
                    config->upstreams[outcome.upstream_id].addrs[0].sin_family == AF_INET &&
                    config->upstreams[outcome.upstream_id].max_inflight == 0;
                const RequestPolicyBodyState request_body_state =
                    outcome.request_policy_id == 0
                        ? RequestPolicyBodyState::Complete
                        : inspect_request_policy_body(conn, outcome.request_policy_id);
                ResponseReadDeadlineProfile outcome_profile = ResponseReadDeadlineProfile::None;
                if (config != nullptr &&
                    config->response_policy_id_is_valid(forward_response_policy_id) &&
                    config->failure_policy_id_is_valid(forward_failure_policy_id) &&
                    config->timeout_failure_policy_id_is_valid(forward_timeout_failure_policy_id)) {
                    outcome_profile = classify_response_read_deadline_profile(
                        conn,
                        config->response_policies
                            [range_int{forward_response_policy_id}.template to<i64>() - 1],
                        config->failure_policies
                            [range_int{forward_failure_policy_id}.template to<i64>() - 1],
                        config->failure_policies
                            [range_int{forward_timeout_failure_policy_id}.template to<i64>() - 1],
                        forward_response_buffering,
                        outcome.request_policy_id);
                }
                staged_fixed_head_continuation =
                    outcome_profile == ResponseReadDeadlineProfile::None &&
                    conn.response_read_deadline_profile ==
                        ResponseReadDeadlineProfile::FixedContentLengthUploadHeaderOnlyHead &&
                    conn.response_read_deadline_state == ResponseReadDeadlineState::Validated &&
                    fn == nullptr && !conn.request_policy_body_pending &&
                    request_body_state == RequestPolicyBodyState::Complete &&
                    forward_response_buffering == ForwardResponseBufferingMode::None &&
                    outcome.upstream_id == conn.response_read_deadline_upload.upstream_id &&
                    outcome.request_policy_id ==
                        conn.response_read_deadline_upload.request_policy_id &&
                    outcome.policy_bundle_id == conn.response_read_deadline_bundle_id &&
                    original_outcome_response_policy_id == forward_response_policy_id &&
                    original_outcome_failure_policy_id == forward_failure_policy_id &&
                    original_outcome_timeout_failure_policy_id ==
                        forward_timeout_failure_policy_id &&
                    response_read_deadline_fixed_upload_route_stable(conn, true);
                if (staged_fixed_head_continuation) {
                    outcome_profile = conn.response_read_deadline_profile;
                }
                const bool staged_fixed_upload_continuation =
                    outcome_profile == ResponseReadDeadlineProfile::None &&
                    conn.response_read_deadline_profile ==
                        ResponseReadDeadlineProfile::
                            FixedContentLengthUploadNonHeadContentLengthZero &&
                    conn.response_read_deadline_state == ResponseReadDeadlineState::Validated &&
                    fn == nullptr && !conn.request_policy_body_pending &&
                    request_body_state == RequestPolicyBodyState::Complete &&
                    forward_response_buffering_uses_content_length_machinery(
                        forward_response_buffering) &&
                    forward_response_buffering_uses_content_length_machinery(
                        conn.response_read_deadline_buffering) &&
                    conn.req_method == std::to_underlying(LogHttpMethod::Get) &&
                    conn.response_read_deadline_route_method == kRouteMethodGet &&
                    outcome.policy_bundle_id == conn.response_read_deadline_bundle_id &&
                    outcome.request_policy_id ==
                        std::to_underlying(RequestPolicyId::Http11FixedStrip) &&
                    response_read_deadline_fixed_upload_route_stable(conn, true);
                if (staged_fixed_upload_continuation) {
                    outcome_profile = conn.response_read_deadline_profile;
                }
                const bool fixed_upload =
                    response_read_deadline_profile_is_fixed_upload(outcome_profile);
                const bool header_only_head_explicit_close =
                    outcome_profile == ResponseReadDeadlineProfile::HeaderOnlyHead &&
                    forward_response_buffering == ForwardResponseBufferingMode::None &&
                    conn.req_method == std::to_underlying(LogHttpMethod::Head) &&
                    conn.response_read_deadline_upload.downstream_close &&
                    !conn.req_client_keep_alive && conn.req_client_connection_close &&
                    conn.req_client_connection_close_exact &&
                    conn.req_client_connection_count == 1 && conn.pipeline_depth == 0 &&
                    conn.http1_pipeline_request_generation == 0;
                const bool header_only_head_keep_alive =
                    outcome_profile == ResponseReadDeadlineProfile::HeaderOnlyHead &&
                    forward_response_buffering == ForwardResponseBufferingMode::None &&
                    conn.req_method == std::to_underlying(LogHttpMethod::Head) &&
                    outcome.request_policy_id ==
                        std::to_underlying(RequestPolicyId::Http11FixedStrip) &&
                    !conn.response_read_deadline_upload.downstream_close &&
                    response_read_deadline_default_persistence_is_stable(conn) &&
                    conn.handler_gen != 0 && conn.pipeline_depth == 0 &&
                    conn.http1_pipeline_request_generation == 0;
                const bool header_only_head_materialization =
                    header_only_head_explicit_close || header_only_head_keep_alive;
                const auto& deadline_proof = conn.response_read_deadline_upload;
                const bool coalesced_get =
                    outcome_profile ==
                        ResponseReadDeadlineProfile::BodylessNonHeadContentLengthZero &&
                    inspect_response_read_deadline_coalesced_get_phase1(conn) && fn != nullptr &&
                    deadline_proof.route_fn == fn && deadline_proof.handler_generation != 0 &&
                    deadline_proof.handler_generation == conn.handler_gen &&
                    range_int{deadline_proof.raw_header_end}.value() == conn.req_initial_send_len &&
                    range_int{deadline_proof.raw_total_length}.value() ==
                        conn.req_initial_send_len &&
                    deadline_proof.raw_content_length == 0;
                const bool bodyless_get_materialization =
                    outcome_profile ==
                        ResponseReadDeadlineProfile::BodylessNonHeadContentLengthZero &&
                    forward_response_buffering_uses_content_length_machinery(
                        forward_response_buffering) &&
                    conn.req_method == std::to_underlying(LogHttpMethod::Get) &&
                    conn.response_read_deadline_route_method == kRouteMethodGet &&
                    !conn.req_client_has_content_length &&
                    conn.req_client_content_length_count == 0 &&
                    (response_read_deadline_default_persistence_is_stable(conn) ||
                     complete_content_length_explicit_close_request_is_stable(
                         conn, deadline_proof, forward_response_buffering, outcome_profile)) &&
                    conn.pipeline_depth == 0 && conn.http1_pipeline_request_generation == 0 &&
                    range_int{conn.recv_buf.len()}.value() == conn.req_initial_send_len &&
                    bodyless_get_complete_content_length_request_policy_is_admitted(
                        outcome.request_policy_id) &&
                    fn != nullptr && deadline_proof.route_fn == fn &&
                    deadline_proof.handler_generation == conn.handler_gen &&
                    deadline_proof.route_index < config->route_count &&
                    deadline_proof.raw_header_end == 0 && deadline_proof.raw_content_length == 0 &&
                    deadline_proof.raw_total_length == 0 &&
                    deadline_proof.rewritten_header_end == 0 &&
                    deadline_proof.rewritten_total_length == 0 &&
                    deadline_proof.expected_upload_length == 0 &&
                    deadline_proof.upload_episode == 0 && deadline_proof.upstream_id == 0xffffu &&
                    deadline_proof.request_policy_id == 0;
                strict_pipeline_successor =
                    http1_pipeline_request_is_current_successor(conn) &&
                    http1_pipeline_request_generation_jit_candidate_is_stable(
                        conn,
                        deadline_proof,
                        outcome_profile,
                        forward_response_buffering,
                        conn.req_method,
                        conn.response_read_deadline_route_method,
                        outcome.request_policy_id);
                const bool deadline_phase_valid =
                    (conn.response_read_deadline_state == ResponseReadDeadlineState::Preflight &&
                     ((!fixed_upload && !coalesced_get && !strict_pipeline_successor) ||
                      (strict_pipeline_successor && fn != nullptr) ||
                      (fn != nullptr && fn == conn.response_read_deadline_upload.route_fn))) ||
                    (fixed_upload &&
                     conn.response_read_deadline_state == ResponseReadDeadlineState::Validated &&
                     fn == nullptr && !conn.request_policy_body_pending &&
                     request_body_state == RequestPolicyBodyState::Complete);
                const bool request_policy_valid =
                    header_only_head_materialization
                        ? outcome.request_policy_id ==
                                  std::to_underlying(RequestPolicyId::Http11FixedStrip) &&
                              request_body_state == RequestPolicyBodyState::Complete
                    : fixed_upload
                        ? (outcome_profile == ResponseReadDeadlineProfile::
                                                  FixedContentLengthUploadHeaderOnlyHead
                               ? fixed_upload_head_request_policy_is_admitted(
                                     outcome.request_policy_id)
                               : outcome.request_policy_id ==
                                     std::to_underlying(RequestPolicyId::Http11FixedStrip)) &&
                              request_body_state != RequestPolicyBodyState::Invalid
                    : complete_content_length_buffering
                        ? (complete_content_length_request_policy_is_admitted(
                               outcome.request_policy_id) ||
                           (outcome_profile ==
                                ResponseReadDeadlineProfile::BodylessNonHeadContentLengthZero &&
                            conn.req_method == std::to_underlying(LogHttpMethod::Get) &&
                            conn.response_read_deadline_route_method == kRouteMethodGet &&
                            bodyless_get_complete_content_length_request_policy_is_admitted(
                                outcome.request_policy_id))) &&
                              request_body_state == RequestPolicyBodyState::Complete
                        : outcome.request_policy_id == 0 ||
                              (response_read_deadline_request_policy_is_admitted(
                                   outcome.request_policy_id) &&
                               request_body_state == RequestPolicyBodyState::Complete);
                if (!loop_supports_deadline || !deadline_phase_valid ||
                    conn.response_read_deadline_owner_generation == 0 ||
                    conn.response_read_deadline_owner_generation !=
                        conn.response_read_deadline_generation ||
                    outcome.policy_bundle_id == 0 ||
                    outcome.policy_bundle_id != conn.response_read_deadline_bundle_id ||
                    outcome.response_read_timeout_seconds != conn.response_read_deadline_seconds ||
                    forward_response_buffering != conn.response_read_deadline_buffering ||
                    outcome_profile == ResponseReadDeadlineProfile::None ||
                    outcome_profile != conn.response_read_deadline_profile ||
                    conn.response_read_deadline_method != conn.req_method ||
                    !response_read_deadline_route_method_matches(
                        conn.response_read_deadline_method,
                        conn.response_read_deadline_route_method) ||
                    (coalesced_get &&
                     !bodyless_get_complete_content_length_request_policy_is_admitted(
                         outcome.request_policy_id)) ||
                    !target_valid || !request_policy_valid || conn.target_transform_recorded ||
                    conn.req_path_overridden || conn.req_header_override_count != 0 ||
                    conn.req_header_override_overflow || conn.resp_header_mutation_count != 0 ||
                    conn.resp_header_mutation_pending_count != 0 ||
                    conn.resp_header_mutation_pending_overflow ||
                    conn.resp_header_mutation_overflow || conn.protocol != ConnProtocol::Http11 ||
                    (conn.tls_active &&
                     (!(bodyless_get_materialization || coalesced_get) ||
                      !response_read_deadline_tls_http11_engine_is_stable(conn))) ||
                    !http1_pipeline_request_generation_jit_candidate_is_stable(
                        conn,
                        deadline_proof,
                        outcome_profile,
                        forward_response_buffering,
                        conn.req_method,
                        conn.response_read_deadline_route_method,
                        outcome.request_policy_id) ||
                    (!fixed_upload && !coalesced_get &&
                     (conn.req_body_mode != BodyMode::None || conn.req_body_remaining != 0 ||
                      conn.request_body_fully_buffered ||
                      range_int{conn.recv_buf.len()}.value() != conn.req_initial_send_len)) ||
                    (fixed_upload &&
                     !response_read_deadline_fixed_upload_route_stable(
                         conn, request_body_state == RequestPolicyBodyState::Complete))) {
                    loop->close_conn(conn);
                    return;
                }
                tls_complete_get_deadline_outcome_valid =
                    conn.tls_active && (bodyless_get_materialization || coalesced_get) &&
                    request_policy_valid && target_valid &&
                    response_read_deadline_tls_http11_engine_is_stable(conn);
                if (fixed_upload) {
                    auto& proof = conn.response_read_deadline_upload;
                    if ((proof.upstream_id != 0xffffu &&
                         proof.upstream_id != outcome.upstream_id) ||
                        (proof.request_policy_id != 0 &&
                         proof.request_policy_id != outcome.request_policy_id)) {
                        loop->close_conn(conn);
                        return;
                    }
                    proof.upstream_id = outcome.upstream_id;
                    proof.request_policy_id = outcome.request_policy_id;
                } else if (complete_content_length_buffering) {
                    auto& proof = conn.response_read_deadline_upload;
                    if (proof.request_policy_id != 0 ||
                        ((coalesced_get || bodyless_get_materialization) &&
                         proof.upstream_id != 0xffffu)) {
                        loop->close_conn(conn);
                        return;
                    }
                    // A pipeline successor remains generation-only until its
                    // exact Http11FixedStrip request has been materialized.
                    if (!strict_pipeline_successor) {
                        proof.request_policy_id = outcome.request_policy_id;
                        if (coalesced_get || bodyless_get_materialization)
                            proof.upstream_id = outcome.upstream_id;
                        if (bodyless_get_materialization) {
                            proof.raw_header_end = conn.req_header_end;
                            proof.raw_total_length = conn.req_header_end;
                        }
                    }
                } else if (header_only_head_materialization) {
                    auto& proof = conn.response_read_deadline_upload;
                    if (proof.handler_generation == 0 ||
                        proof.handler_generation != conn.handler_gen || proof.route_fn == nullptr ||
                        fn == nullptr || proof.route_fn != fn ||
                        proof.route_index >= config->route_count ||
                        (proof.upstream_id != 0xffffu &&
                         proof.upstream_id != outcome.upstream_id) ||
                        proof.request_policy_id != 0 ||
                        outcome.request_policy_id !=
                            std::to_underlying(RequestPolicyId::Http11FixedStrip)) {
                        loop->close_conn(conn);
                        return;
                    }
                    proof.upstream_id = outcome.upstream_id;
                    proof.request_policy_id = outcome.request_policy_id;
                }
                fixed_upload_head_initial_phase =
                    outcome_profile ==
                        ResponseReadDeadlineProfile::FixedContentLengthUploadHeaderOnlyHead &&
                    conn.response_read_deadline_profile ==
                        ResponseReadDeadlineProfile::FixedContentLengthUploadHeaderOnlyHead &&
                    conn.response_read_deadline_state == ResponseReadDeadlineState::Preflight &&
                    forward_response_buffering == ForwardResponseBufferingMode::None &&
                    conn.response_read_deadline_buffering == ForwardResponseBufferingMode::None &&
                    conn.req_method == std::to_underlying(LogHttpMethod::Head) &&
                    conn.response_read_deadline_method == conn.req_method && fn != nullptr &&
                    fn == conn.response_read_deadline_upload.route_fn;
                conn.response_read_deadline_state = ResponseReadDeadlineState::Validated;
            } else if (conn.response_read_deadline_state != ResponseReadDeadlineState::None) {
                // A preflight-marked route must return the same immutable bundle;
                // absence or a mismatched outcome cannot silently shed timing.
                loop->close_conn(conn);
                return;
            }
            if (outcome.response_read_timeout_seconds != 0 && config != nullptr) {
                const bool fixed_upload_head_policies_admitted =
                    forward_response_policy_id != 0 && forward_failure_policy_id != 0 &&
                    forward_timeout_failure_policy_id != 0 &&
                    admitted_fixed_upload_head_timeout_policies_valid(
                        config->response_policies[(range_int{forward_response_policy_id} -
                                                   range_constant<1>())
                                                      .max(range_constant<0>())
                                                      .index()],
                        config->failure_policies[(range_int{forward_failure_policy_id} -
                                                  range_constant<1>())
                                                     .max(range_constant<0>())
                                                     .index()],
                        config->failure_policies[(range_int{forward_timeout_failure_policy_id} -
                                                  range_constant<1>())
                                                     .max(range_constant<0>())
                                                     .index()]);
                fixed_upload_head_admitted =
                    fixed_upload_head_policies_admitted &&
                    (fixed_upload_head_initial_phase || staged_fixed_head_continuation);
            }
            if (conn.target_transform_recorded) {
                // Validate every deterministic Forward reference and the bounded
                // transform domain before touching recv_buf. The transform is
                // deliberately last: policy rebuilding and response snapshots
                // must never observe a partially or incorrectly validated target.
                if (config == nullptr || outcome.upstream_id >= config->upstream_count) {
                    reject_request_policy(loop, conn);
                    return;
                }
                const bool general_target =
                    config->target_transform_id_is_valid(conn.target_transform_id) &&
                    config->target_transforms[(range_int{conn.target_transform_id} -
                                               range_constant<1>())
                                                  .max(range_constant<0>())
                                                  .index()]
                            .mode != ForwardTargetTransformMode::CleanPrefix;
                const u16 target_response_policy_id = forward_response_policy_id;
                const u16 target_failure_policy_id = forward_failure_policy_id;
                const u16 target_timeout_failure_policy_id = forward_timeout_failure_policy_id;
                if ((target_response_policy_id != 0 &&
                     !config->response_policy_id_is_valid(target_response_policy_id)) ||
                    (target_failure_policy_id != 0 &&
                     !config->failure_policy_id_is_valid(target_failure_policy_id)) ||
                    (target_timeout_failure_policy_id != 0 &&
                     !config->timeout_failure_policy_id_is_valid(
                         target_timeout_failure_policy_id)) ||
                    (target_failure_policy_id != 0 &&
                     !failure_policy_runtime_supported(
                         config->failure_policies[(range_int{target_failure_policy_id} -
                                                   range_constant<1>())
                                                      .max(range_constant<0>())
                                                      .index()])) ||
                    (target_timeout_failure_policy_id != 0 &&
                     !failure_policy_runtime_supported(
                         config->failure_policies[(range_int{target_timeout_failure_policy_id} -
                                                   range_constant<1>())
                                                      .max(range_constant<0>())
                                                      .index()])) ||
                    !forward_policy_head_modes_compatible(*config,
                                                          target_response_policy_id,
                                                          target_failure_policy_id,
                                                          target_timeout_failure_policy_id) ||
                    (outcome.request_policy_id != 0 &&
                     (!request_policy_is_supported(outcome.request_policy_id) ||
                      inspect_request_policy_body(conn, outcome.request_policy_id) !=
                          RequestPolicyBodyState::Complete)) ||
                    // `host: .preserve` (ID4) is ordinary-forward-only: it
                    // never carries timing/buffering custody and
                    // target_transform's request-target rewrite has no
                    // proven interaction with it (src/compiler/analyze.cc
                    // rejects this combination at compile time for
                    // ordinary Rut source). A direct-RIR/JIT-constructed
                    // outcome bypasses that analyzer entirely, so this
                    // runtime preflight must enforce the same exclusion
                    // before materialization -- request_policy_is_supported
                    // above admits ID4 like any other supported policy and
                    // would otherwise let this combination reach the
                    // upstream (Codex sweep-2 review, PR #696).
                    (!general_target && request_policy_preserves_host(outcome.request_policy_id))) {
                    reject_response_policy(loop, conn);
                    return;
                }
                if (target_response_policy_id != 0 &&
                    !response_policy_runtime_supported(
                        config->response_policies[(range_int{target_response_policy_id} -
                                                   range_constant<1>())
                                                      .max(range_constant<0>())
                                                      .index()])) {
                    reject_response_policy(loop, conn);
                    return;
                }
                const auto& target = config->upstreams[outcome.upstream_id];
                if (target.http2 || (target.tls.enabled && conn.req_wants_upgrade)) {
                    conn.pending_handler_fn = nullptr;
                    conn.resp_status = 503;
                    format_static_response(conn,
                                           503,
                                           false,
                                           http1_request_is_head(conn),
                                           ordinary_local_response_version(conn));
                    conn.keep_alive = false;
                    conn.transition_to_sending(&on_response_sent<Loop>);
                    send_terminal_response(loop, conn);
                    return;
                }
                bool response_policy_request_connection = false;
                if (target_response_policy_id != 0) {
                    response_policy_request_connection =
                        config
                            ->response_policies[(range_int{target_response_policy_id} -
                                                 range_constant<1>())
                                                    .max(range_constant<0>())
                                                    .index()]
                            .connection == ResponsePolicyConnection::Request;
                }
                if (!general_target &&
                    (target.addr_count != 1 || target.addrs[0].sin_family != AF_INET ||
                     conn.req_http_version != std::to_underlying(HttpVersion::Http11) ||
                     conn.req_method == std::to_underlying(LogHttpMethod::Head) ||
                     conn.tls_active || conn.req_path_canon.ptr == nullptr ||
                     conn.req_wants_upgrade || conn.req_body_mode != BodyMode::None ||
                     conn.req_body_remaining != 0 || conn.request_body_fully_buffered ||
                     (target_response_policy_id != 0 && !response_policy_request_connection &&
                      !conn.req_keep_alive) ||
                     conn.req_header_override_count != 0 || conn.req_header_override_overflow ||
                     conn.resp_header_mutation_count != 0 ||
                     conn.resp_header_mutation_pending_count != 0 ||
                     conn.resp_header_mutation_pending_overflow ||
                     conn.resp_header_mutation_overflow)) {
                    reject_request_policy(loop, conn);
                    return;
                }
                // Resolve and materialize against the pinned table only after all
                // references and domain guards have passed. Forged IDs and inputs
                // outside the bounded clean H1 domain remain fail-closed.
                if (config == nullptr || !materialize_request_target_transform(conn, *config)) {
                    reject_request_policy(loop, conn);
                    return;
                }
            }
            range_int<0, RouteConfig::kMaxUpstreams> checked_upstream_id;
            if (!config || outcome.upstream_id >= config->upstream_count ||
                !checked_upstream_id.try_set(outcome.upstream_id)) {
                // Unresolvable upstream id — handler returned a value
                // the config doesn't know. Fail closed with 502 rather
                // than hanging or silently discarding the request.
                conn.resp_status = kStatusBadGateway;
                format_static_response(
                    conn, 502, /*keep_alive=*/false, http1_request_is_head(conn));
                conn.keep_alive = false;
                conn.transition_to_sending(&on_response_sent<Loop>);
                send_terminal_response(loop, conn);
                return;
            }
            const u16 kUpstreamId = checked_upstream_id.to<u16>();
            if (!live_dns_target && outcome.request_policy_id == 0 &&
                outcome.policy_bundle_id == 0 && forward_response_policy_id == 0 &&
                forward_failure_policy_id == 0 && forward_timeout_failure_policy_id == 0 &&
                !config->upstreams[outcome.upstream_id].http2 &&
                try_http_cache_response(loop, conn, kUpstreamId))
                return;
            if (outcome.policy_bundle_id == 0) {
                if ((forward_failure_policy_id != 0 &&
                     !config->failure_policy_id_is_valid(forward_failure_policy_id)) ||
                    (forward_timeout_failure_policy_id != 0 &&
                     (forward_response_policy_id == 0 || forward_failure_policy_id == 0 ||
                      !config->timeout_failure_policy_id_is_valid(
                          forward_timeout_failure_policy_id)))) {
                    reject_response_policy(loop, conn);
                    return;
                }
            }
            if (forward_response_policy_id != 0 &&
                !config->response_policy_id_is_valid(forward_response_policy_id)) {
                // Validate direct response IDs at the same pre-body boundary
                // as failure IDs; a malformed ID must not be parked in a
                // request-policy body wait and resolved later.
                reject_response_policy(loop, conn);
                return;
            }
            if (!forward_policy_head_modes_compatible(*config,
                                                      forward_response_policy_id,
                                                      forward_failure_policy_id,
                                                      forward_timeout_failure_policy_id)) {
                // A failure SuppressBody policy is meaningful only when the
                // success policy carries the same disposition.  Response-only
                // SuppressBody remains valid for the existing HEAD success
                // path, but mismatched pairs fail before any body wait.
                reject_response_policy(loop, conn);
                return;
            }
            bool suppress_body_head =
                forward_response_policy_id != 0 &&
                config->response_policies[(range_int{forward_response_policy_id} -
                                           range_constant<1>())
                                              .max(range_constant<0>())
                                              .index()]
                        .head_mode == ResponsePolicyHeadMode::SuppressBody &&
                response_policy_suppress_head_admitted(
                    conn,
                    config->response_policies[(range_int{forward_response_policy_id} -
                                               range_constant<1>())
                                                  .max(range_constant<0>())
                                                  .index()],
                    forward_failure_policy_id != 0,
                    outcome.request_policy_id);
            if (fixed_upload_head_admitted) {
                suppress_body_head = true;
            }
            const bool suppress_failure_head =
                forward_response_policy_id != 0 && forward_failure_policy_id != 0 &&
                config->response_policies[(range_int{forward_response_policy_id} -
                                           range_constant<1>())
                                              .max(range_constant<0>())
                                              .index()]
                        .head_mode == ResponsePolicyHeadMode::SuppressBody &&
                config->failure_policies[(range_int{forward_failure_policy_id} -
                                          range_constant<1>())
                                             .max(range_constant<0>())
                                             .index()]
                        .head_mode == FailurePolicyHeadMode::SuppressBody &&
                suppress_body_head;
            // Validate the selected failure disposition before request-body
            // waiting, policy rewriting, target materialisation, or any
            // upstream resource can be touched. Only the paired SuppressBody
            // contract below is executable in this increment.
            if (forward_failure_policy_id != 0 &&
                !failure_policy_runtime_supported(
                    config->failure_policies[(range_int{forward_failure_policy_id} -
                                              range_constant<1>())
                                                 .max(range_constant<0>())
                                                 .index()]) &&
                !suppress_failure_head) {
                reject_response_policy(loop, conn);
                return;
            }
            if (forward_timeout_failure_policy_id != 0 &&
                (!config->timeout_failure_policy_id_is_valid(forward_timeout_failure_policy_id) ||
                 (!failure_policy_runtime_supported(
                      config->failure_policies[(range_int{forward_timeout_failure_policy_id} -
                                                range_constant<1>())
                                                   .max(range_constant<0>())
                                                   .index()]) &&
                  !suppress_failure_head))) {
                reject_response_policy(loop, conn);
                return;
            }
            // A paired SuppressBody contract is deliberately narrower than
            // ordinary response-only policy handling: it must prove the full
            // explicit-close HEAD domain before request-policy body waiting,
            // rewriting, or any upstream resource is touched.
            if (forward_failure_policy_id != 0 &&
                config->failure_policies[(range_int{forward_failure_policy_id} -
                                          range_constant<1>())
                                             .max(range_constant<0>())
                                             .index()]
                        .head_mode == FailurePolicyHeadMode::SuppressBody &&
                !suppress_failure_head) {
                reject_response_policy(loop, conn);
                return;
            }
            auto& target = config->upstreams[outcome.upstream_id];
            if (target.http2 && h1ws_h2_start(loop, conn, selected_route, outcome.upstream_id))
                return;
            if (target.http2 || (target.tls.enabled && conn.req_wants_upgrade)) {
                conn.pending_handler_fn = nullptr;
                conn.resp_status = 503;
                format_static_response(conn,
                                       503,
                                       false,
                                       http1_request_is_head(conn),
                                       ordinary_local_response_version(conn));
                conn.keep_alive = false;
                conn.transition_to_sending(&on_response_sent<Loop>);
                send_terminal_response(loop, conn);
                return;
            }
            if (strict_pipeline_successor) {
                RouteParam params[kMaxRouteParams]{};
                u32 param_count = 0;
                const u8 method_key = route_method_key(static_cast<LogHttpMethod>(conn.req_method));
                const RouteEntry* selected = config->match_canonical(conn.req_path_canon,
                                                                     method_key,
                                                                     params,
                                                                     &param_count,
                                                                     kMaxRouteParams,
                                                                     conn.routing_host());
                if (selected == nullptr || selected->fn != fn ||
                    !response_read_deadline_route_index(
                        *config, selected, &strict_pipeline_successor_route_index)) {
                    loop->close_conn(conn);
                    return;
                }
                if (selected->action != RouteAction::JitHandler || selected->needs_req_body ||
                    selected->rate_limit.count != 0 || selected->throttle_down_bps != 0 ||
                    selected->request_body_limit != 0 || selected->http_cache_ttl != 0 ||
                    selected->ws_terminate || selected->method != kRouteMethodGet ||
                    !forward_preflight_mode_can_own_runtime_deadline(
                        selected->forward_preflight_mode) ||
                    selected->preflight_forward_policy_bundle_id != outcome.policy_bundle_id ||
                    target.addr_count != 1 || target.addrs[0].sin_family != AF_INET ||
                    target.max_inflight != 0) {
                    loop->close_conn(conn);
                    return;
                }
            }
            // Policy rewriting uses the request buffers before the response
            // mutation snapshot is established. Reject combinations and
            // multi-endpoint targets before allocating slots or selecting an
            // endpoint; never emit a Host for an endpoint that may differ on
            // retry.
            const bool bodyless_get_retained_policy_admitted =
                complete_content_length_buffering && outcome.response_read_timeout_seconds != 0 &&
                conn.response_read_deadline_profile ==
                    ResponseReadDeadlineProfile::BodylessNonHeadContentLengthZero &&
                conn.req_method == std::to_underlying(LogHttpMethod::Get) &&
                conn.response_read_deadline_route_method == kRouteMethodGet &&
                ((!strict_pipeline_successor && http1_pipeline_request_is_legacy(conn) &&
                  bodyless_get_complete_content_length_request_policy_is_admitted(
                      outcome.request_policy_id)) ||
                 (strict_pipeline_successor &&
                  outcome.request_policy_id ==
                      std::to_underlying(RequestPolicyId::Http11FixedTrimSpPreserveHtab) &&
                  http1_pipeline_successor_materialization_is_stable(conn,
                                                                     outcome.request_policy_id)));
            if (outcome.request_policy_id != 0 &&
                (!(complete_content_length_buffering
                       ? (complete_content_length_request_policy_is_admitted(
                              outcome.request_policy_id) ||
                          bodyless_get_retained_policy_admitted)
                       : request_policy_is_supported(outcome.request_policy_id)) ||
                 target.addr_count != 1 || conn.resp_header_mutation_count != 0 ||
                 conn.resp_header_mutation_pending_count != 0 ||
                 conn.resp_header_mutation_pending_overflow || conn.resp_header_mutation_overflow ||
                 conn.req_path_overridden || conn.req_header_override_count != 0 ||
                 conn.req_header_override_overflow)) {
                reject_request_policy(loop, conn);
                return;
            }
            bool request_policy_prepared = false;
            if (outcome.request_policy_id != 0) {
                const RequestPolicyBodyState body_state =
                    inspect_request_policy_body(conn, outcome.request_policy_id);
                if (body_state == RequestPolicyBodyState::Invalid) {
                    reject_request_policy(loop, conn);
                    return;
                }
                if (body_state == RequestPolicyBodyState::Waiting) {
                    // The handler has already run and request_config remains pinned
                    // for the epoch. Retain only the compact Forward outcome; no
                    // slot, upstream fd, or policy rewrite is created yet.
                    conn.request_policy_body_pending = true;
                    conn.pending_forward_upstream_id = outcome.upstream_id;
                    conn.pending_forward_request_policy_id = outcome.request_policy_id;
                    conn.pending_forward_response_policy_id = forward_response_policy_id;
                    conn.pending_forward_failure_policy_id = forward_failure_policy_id;
                    conn.pending_forward_timeout_failure_policy_id =
                        forward_timeout_failure_policy_id;
                    conn.request_policy_id = outcome.request_policy_id;
                    conn.transition_to_reading_body(&on_request_policy_body_recvd<Loop>);
                    if (!loop->submit_recv(conn)) loop->close_conn(conn);
                    return;
                }
            }
            const auto kBackend =
                live_dns_target ? 0
                : (target.hc_require_initial_success || target.failover_mask != 0) &&
                        !current_health_generation(loop, config)
                    ? target.addr_count
                    : select_forward_backend(config,
                                             conn.shard_id,
                                             conn.forward_load_balance,
                                             kUpstreamId,
                                             target.addr_count,
                                             monotonic_us());
            detail::BackendSlot selected_backend;
            if (kBackend >= target.addr_count || !selected_backend.try_set(kBackend)) {
                release_upstream_slot(loop, conn);
                conn.pending_handler_fn = nullptr;
                conn.resp_status = 503;
                format_static_response(conn,
                                       503,
                                       false,
                                       http1_request_is_head(conn),
                                       ordinary_local_response_version(conn));
                conn.keep_alive = false;
                conn.transition_to_sending(&on_response_sent<Loop>);
                send_terminal_response(loop, conn);
                return;
            }
            conn.upstream_attempted_backends |= detail::backend_bit(selected_backend);
            if (outcome.request_policy_id != 0) {
                if (!apply_request_policy(
                        conn, target.addrs[kBackend], outcome.request_policy_id)) {
                    if (conn.response_read_deadline_state == ResponseReadDeadlineState::Validated)
                        loop->close_conn(conn);
                    else
                        reject_request_policy(loop, conn);
                    return;
                }
                if (strict_pipeline_successor) {
                    auto& proof = conn.response_read_deadline_upload;
                    ResponseReadDeadlineUploadProof materialized_proof = proof;
                    materialized_proof.request_policy_id = conn.request_policy_id;
                    if (!http1_pipeline_successor_request_shape_is_stable(
                            conn,
                            materialized_proof,
                            conn.response_read_deadline_profile,
                            conn.response_read_deadline_buffering,
                            conn.response_read_deadline_method,
                            conn.response_read_deadline_route_method) ||
                        !bodyless_get_complete_content_length_request_policy_is_admitted(
                            conn.request_policy_id) ||
                        proof.handler_generation != conn.http1_pipeline_request_generation ||
                        proof.raw_header_end != 0 || proof.raw_content_length != 0 ||
                        proof.raw_total_length != 0 || proof.rewritten_header_end != 0 ||
                        proof.rewritten_total_length != 0 || proof.expected_upload_length != 0 ||
                        proof.upload_episode != 0 || proof.route_index != 0xffffu ||
                        proof.upstream_id != 0xffffu || proof.request_policy_id != 0 ||
                        proof.route_fn != nullptr) {
                        loop->close_conn(conn);
                        return;
                    }
                    proof.rewritten_header_end = conn.req_header_end;
                    proof.rewritten_total_length = conn.req_header_end;
                    proof.expected_upload_length = conn.req_header_end;
                }
                if (conn.response_read_deadline_profile ==
                        ResponseReadDeadlineProfile::BodylessNonHeadContentLengthZero &&
                    conn.response_read_deadline_upload.raw_total_length != 0) {
                    auto& proof = conn.response_read_deadline_upload;
                    HttpParser rewritten_parser;
                    ParsedRequest rewritten_request;
                    rewritten_parser.reset();
                    rewritten_request.reset();
                    const bool retained_bodyless_policy =
                        forward_response_buffering_uses_content_length_machinery(
                            conn.response_read_deadline_buffering) &&
                        conn.response_read_deadline_route_method == kRouteMethodGet &&
                        conn.request_policy_id ==
                            std::to_underlying(RequestPolicyId::Http11FixedTrimSpPreserveHtab);
                    if (!(conn.request_policy_id ==
                              std::to_underlying(RequestPolicyId::Http11FixedStrip) ||
                          (retained_bodyless_policy &&
                           conn.response_read_deadline_method ==
                               std::to_underlying(LogHttpMethod::Get))) ||
                        conn.req_initial_send_len == 0 ||
                        conn.req_initial_send_len != range_int{conn.req_header_end}.value() ||
                        conn.req_initial_send_len > range_int{conn.recv_buf.len()}.value() ||
                        rewritten_parser.parse(conn.recv_buf.data(),
                                               conn.req_header_end,
                                               &rewritten_request) != ParseStatus::Complete ||
                        range_int{rewritten_parser.header_end}.value() !=
                            conn.req_initial_send_len ||
                        rewritten_request.method != HttpMethod::GET ||
                        rewritten_request.version != HttpVersion::Http11 ||
                        rewritten_request.has_content_length || rewritten_request.chunked ||
                        rewritten_request.upgrade || rewritten_request.has_upgrade_header) {
                        loop->close_conn(conn);
                        return;
                    }
                    proof.rewritten_header_end = conn.req_header_end;
                    proof.rewritten_total_length = conn.req_header_end;
                    proof.expected_upload_length = conn.req_header_end;
                }
                if (response_read_deadline_profile_is_fixed_upload(
                        conn.response_read_deadline_profile)) {
                    ResponseReadDeadlineFixedUploadRequest rewritten{};
                    auto& proof = conn.response_read_deadline_upload;
                    if (!inspect_response_read_deadline_fixed_upload_request(
                            conn,
                            conn.response_read_deadline_profile,
                            conn.response_read_deadline_buffering,
                            &rewritten) ||
                        rewritten.content_length != proof.raw_content_length ||
                        rewritten.total_length != conn.recv_buf.len() ||
                        conn.req_initial_send_len != range_int{rewritten.total_length}.value() ||
                        conn.req_header_end != rewritten.header_end ||
                        conn.req_body_remaining != 0 || !conn.request_body_fully_buffered ||
                        conn.req_body_streamed) {
                        loop->close_conn(conn);
                        return;
                    }
                    proof.rewritten_header_end = rewritten.header_end;
                    proof.rewritten_total_length = rewritten.total_length;
                    proof.expected_upload_length = rewritten.total_length;
                }
                if (conn.response_read_deadline_profile ==
                        ResponseReadDeadlineProfile::HeaderOnlyHead &&
                    (conn.response_read_deadline_upload.downstream_close ||
                     (response_read_deadline_default_persistence_is_stable(conn) &&
                      conn.response_read_deadline_upload.handler_generation != 0 &&
                      conn.response_read_deadline_upload.route_fn != nullptr &&
                      conn.response_read_deadline_upload.request_policy_id ==
                          std::to_underlying(RequestPolicyId::Http11FixedStrip))) &&
                    conn.pipeline_depth == 0 && conn.http1_pipeline_request_generation == 0) {
                    auto& proof = conn.response_read_deadline_upload;
                    if (conn.request_policy_id !=
                            std::to_underlying(RequestPolicyId::Http11FixedStrip) ||
                        proof.handler_generation == 0 ||
                        proof.handler_generation != conn.handler_gen || proof.route_fn == nullptr ||
                        proof.upstream_id != outcome.upstream_id || conn.req_header_end == 0 ||
                        conn.req_initial_send_len != range_int{conn.req_header_end}.value() ||
                        conn.req_initial_send_len != range_int{conn.recv_buf.len()}.value() ||
                        conn.req_body_mode != BodyMode::None || conn.req_body_remaining != 0 ||
                        conn.request_body_fully_buffered || conn.req_body_streamed) {
                        loop->close_conn(conn);
                        return;
                    }
                    proof.rewritten_header_end = conn.req_header_end;
                    proof.rewritten_total_length = conn.req_header_end;
                    proof.expected_upload_length = conn.req_header_end;
                }
                request_policy_prepared = true;
            }
            // Response-policy metadata is carried independently from the request
            // policy. The strict serializer owns the response header bytes, so
            // reserve its slice before allocating a slot or connecting.
            const bool has_failure_policy = forward_failure_policy_id != 0;
            const bool has_timeout_failure_policy = forward_timeout_failure_policy_id != 0;
            bool response_policy_request_connection = false;
            if (forward_response_policy_id != 0 &&
                config->response_policy_id_is_valid(forward_response_policy_id)) {
                response_policy_request_connection =
                    config
                        ->response_policies[(range_int{forward_response_policy_id} -
                                             range_constant<1>())
                                                .max(range_constant<0>())
                                                .index()]
                        .connection == ResponsePolicyConnection::Request;
            }
            if ((forward_response_policy_id != 0 || has_failure_policy) &&
                ((forward_response_policy_id != 0 &&
                  !config->response_policy_id_is_valid(forward_response_policy_id)) ||
                 (has_failure_policy &&
                  !config->failure_policy_id_is_valid(forward_failure_policy_id)) ||
                 (has_timeout_failure_policy &&
                  !config->timeout_failure_policy_id_is_valid(forward_timeout_failure_policy_id)) ||
                 conn.req_http_version != std::to_underlying(HttpVersion::Http11) ||
                 (forward_response_policy_id != 0 && !response_policy_request_connection &&
                  !conn.req_keep_alive) ||
                 (!suppress_body_head &&
                  conn.req_method == std::to_underlying(LogHttpMethod::Head)) ||
                 (conn.tls_active &&
                  (!tls_complete_get_deadline_outcome_valid ||
                   !response_read_deadline_tls_complete_get_profile_is_stable(conn))) ||
                 conn.req_path_canon.ptr == nullptr || conn.req_wants_upgrade ||
                 ((conn.req_body_mode != BodyMode::None || conn.request_body_fully_buffered) &&
                  !request_policy_body_response_admitted(conn)) ||
                 target.addr_count != 1 || target.addrs[0].sin_family != AF_INET ||
                 conn.resp_header_mutation_count != 0 ||
                 conn.resp_header_mutation_pending_count != 0 ||
                 conn.resp_header_mutation_pending_overflow ||
                 conn.resp_header_mutation_overflow)) {
                reject_response_policy(loop, conn);
                return;
            }
            if (forward_response_policy_id != 0 &&
                !response_policy_runtime_supported(
                    config->response_policies[(range_int{forward_response_policy_id} -
                                               range_constant<1>())
                                                  .max(range_constant<0>())
                                                  .index()]) &&
                !suppress_body_head) {
                reject_response_policy(loop, conn);
                return;
            }
            if (forward_response_policy_id != 0) {
                if (!loop->alloc_response_header_buf(conn)) {
                    if (conn.response_read_deadline_state != ResponseReadDeadlineState::None) {
                        loop->close_conn(conn);
                        return;
                    }
                    conn.resp_status = kStatusBadGateway;
                    format_static_response(
                        conn, 502, /*keep_alive=*/false, http1_request_is_head(conn));
                    conn.keep_alive = false;
                    conn.transition_to_sending(&on_response_sent<Loop>);
                    send_terminal_response(loop, conn);
                    return;
                }
                conn.response_policy_id = forward_response_policy_id;
                conn.response_policy_suppress_body = suppress_body_head;
            }
            conn.failure_policy_id = forward_failure_policy_id;
            conn.timeout_failure_policy_id = forward_timeout_failure_policy_id;
            conn.failure_policy_suppress_body = suppress_failure_head;
            if (conn.resp_header_mutation_count != 0 && !loop->alloc_response_header_buf(conn)) {
                if (conn.response_read_deadline_state != ResponseReadDeadlineState::None) {
                    loop->close_conn(conn);
                    return;
                }
                conn.resp_status = kStatusInternalServerError;
                format_static_response(
                    conn, 500, /*keep_alive=*/false, http1_request_is_head(conn));
                conn.keep_alive = false;
                conn.transition_to_sending(&on_response_sent<Loop>);
                send_terminal_response(loop, conn);
                return;
            }
            conn.state = ConnState::Proxying;
            // Upstream concurrency cap — same as the direct RouteAction::Proxy
            // path (a `return forward(...)` JIT route must honor max_inflight too,
            // or JIT-implemented routes could exceed the backend's in-flight cap).
            // Shed with 503 before connecting; slot released on every exit via
            // close_conn's catch-all (or release_upstream_slot at body-done).
            if (target.max_inflight != 0) {
                bool acquired = true;
                if constexpr (requires { loop->upstream_acquire(outcome.upstream_id, 1u); }) {
                    acquired = loop->upstream_acquire(outcome.upstream_id, target.max_inflight);
                }
                if (!acquired) {
                    if (conn.failure_policy_suppress_body) {
                        loop->close_conn(conn);
                        return;
                    }
                    conn.resp_status = 503;
                    format_static_response(
                        conn, 503, /*keep_alive=*/false, http1_request_is_head(conn));
                    conn.keep_alive = false;
                    conn.transition_to_sending(&on_response_sent<Loop>);
                    send_terminal_response(loop, conn);
                    return;
                }
                conn.upstream_slot_held = true;
                conn.upstream_slot_uid = outcome.upstream_id;
            }
            constexpr i64 kUpstreamNameCap = sizeof(conn.upstream_name);
            const i64 name_len = range_int{target.name_len}.value();
            for (i64 i = 0; i < kUpstreamNameCap && i < name_len; i++)
                conn.upstream_name[i] = target.name[i];
            if (name_len < kUpstreamNameCap)
                conn.upstream_name[name_len] = '\0';
            else
                conn.upstream_name[kUpstreamNameCap - 1] = '\0';
            if (conn.upstream_fd >= 0) {
                detach_upstream_close(loop, conn);
                conn.upstream_idx = 0;
            }
            conn.upstream_idx = kUpstreamId;
            conn.upstream_attempts = 1;  // initial attempt; on_upstream_connected retries
            conn.upstream_start_us = monotonic_us();
            conn.upstream_backend_idx = selected_backend.to<u8>();
            if (!live_dns_target) hold_backend_active(conn);

            conn.request_policy_id = outcome.request_policy_id;
            if (conn.request_policy_id != 0 && !request_policy_prepared) {
                // The source compiler rejects these combinations. Keep the
                // runtime guard for direct-RIR/JIT callers so policy never
                // silently loses precedence against an in-place mutation.
                if (conn.req_path_overridden || conn.req_header_override_count != 0 ||
                    conn.req_header_override_overflow ||
                    !apply_request_policy(conn, target.addrs[kBackend], conn.request_policy_id)) {
                    reject_request_policy(loop, conn);
                    return;
                }
            }

            if (forward_response_policy_id == 0 && request_policy_downstream_close_shape(conn) &&
                !loop->alloc_response_header_buf(conn)) {
                conn.resp_status = kStatusInternalServerError;
                format_static_response(conn, 500, /*keep_alive=*/false);
                conn.keep_alive = false;
                conn.transition_to_sending(&on_response_sent<Loop>);
                send_terminal_response(loop, conn);
                return;
            }

            if (strict_pipeline_successor) {
                auto& proof = conn.response_read_deadline_upload;
                proof.route_index = strict_pipeline_successor_route_index;
                proof.upstream_id = outcome.upstream_id;
                proof.request_policy_id = outcome.request_policy_id;
                proof.route_fn = fn;
                if (kBackend != 0 || conn.upstream_start_us == 0 ||
                    !http1_pipeline_request_generation_preconnect_is_stable(
                        conn,
                        proof,
                        conn.response_read_deadline_profile,
                        conn.response_read_deadline_buffering,
                        conn.response_read_deadline_method,
                        conn.response_read_deadline_route_method)) {
                    loop->close_conn(conn);
                    return;
                }
            }

            // Idle reuse (mirrors the direct RouteAction::Proxy path): borrow a live
            // pooled socket to this endpoint and skip the connect. Without this take
            // path, JIT forward(...) completions would deposit idle fds the pool never
            // hands back. On a miss, connect fresh.
            //
            // Strict uploads still require a fresh origin episode. The bounded,
            // bodyless plaintext GET exception retains the exact request write
            // and deadline ownership proofs while borrowing a settled idle fd.
            if constexpr (requires {
                              loop->reuse_idle_upstream(
                                  conn, kUpstreamId, selected_backend.to<u8>());
                          }) {
                if (!live_dns_target &&
                    (conn.response_read_deadline_state == ResponseReadDeadlineState::None ||
                     (conn.response_read_deadline_state == ResponseReadDeadlineState::Validated &&
                      bounded_get_upstream_reuse_is_admitted(conn))) &&
                    !conn.failure_policy_suppress_body &&
                    !(conn.response_policy_id != 0 && request_policy_body_response_domain(conn) &&
                      !bounded_get_upstream_reuse_is_admitted(conn)) &&
                    loop->reuse_idle_upstream(conn, kUpstreamId, selected_backend.to<u8>())) {
                    conn.upstream_reused = true;
                    conn.set_slots(nullptr, nullptr, nullptr, &on_upstream_connected<Loop>);
                    if constexpr (requires {
                                      loop->timer.refresh(&conn, loop->upstream_timeout);
                                  }) {
                        loop->timer.refresh(&conn, loop->upstream_timeout);
                    }
                    on_upstream_connected<Loop>(static_cast<void*>(loop),
                                                conn,
                                                IoEvent{conn.id,
                                                        0,
                                                        0,
                                                        0,
                                                        IoEventType::UpstreamConnect,
                                                        0,
                                                        0,
                                                        conn.upstream_episode});
                    return;
                }
            }

            const i32 kUpstreamFd = UpstreamPool::create_socket();
            if (kUpstreamFd < 0) {
                conn.release_backend_active();
                if (conn.response_read_deadline_state == ResponseReadDeadlineState::Validated) {
                    respond_validated_preconnect_failure(
                        loop, conn, ValidatedPreconnectFailureSite::SocketCreate);
                } else if (conn.failure_policy_id != 0) {
                    respond_upstream_connect_failure(loop, conn);
                } else {
                    conn.resp_status = kStatusBadGateway;
                    format_static_response(
                        conn, 502, /*keep_alive=*/false, http1_request_is_head(conn));
                    conn.keep_alive = false;
                    conn.transition_to_sending(&on_response_sent<Loop>);
                    send_terminal_response(loop, conn);
                }
                return;
            }
            conn.upstream_fd = kUpstreamFd;
            conn.set_slots(nullptr, nullptr, nullptr, &on_upstream_connected<Loop>);
            if (!loop->submit_connect(
                    conn, &target.addrs[kBackend], sizeof(target.addrs[kBackend]))) {
                if (conn.response_read_deadline_state == ResponseReadDeadlineState::Validated) {
                    respond_validated_preconnect_failure(
                        loop, conn, ValidatedPreconnectFailureSite::ConnectSubmit);
                } else if (conn.failure_policy_id != 0) {
                    respond_upstream_connect_failure(loop, conn);
                } else {
                    detach_upstream_close(loop, conn);
                    conn.upstream_idx = 0;
                    conn.resp_status = kStatusBadGateway;
                    format_static_response(
                        conn, 502, /*keep_alive=*/false, http1_request_is_head(conn));
                    conn.keep_alive = false;
                    conn.transition_to_sending(&on_response_sent<Loop>);
                    send_terminal_response(loop, conn);
                }
                return;
            }
            arm_connect_timeout(loop, conn, target);
            return;
        }
        case JitDispatchOutcome::Kind::Error:
        default:
            // Handler returned an unsupported action kind (or nullptr fn);
            // fail closed with 500 rather than hang.
            conn.pending_handler_fn = nullptr;
            conn.resp_status = 500;
            format_static_response(conn,
                                   500,
                                   /*keep_alive=*/false,
                                   conn.req_method == std::to_underlying(LogHttpMethod::Head),
                                   ordinary_local_response_version(conn));
            conn.keep_alive = false;
            conn.transition_to_sending(&on_response_sent<Loop>);
            send_terminal_response(loop, conn);
            return;
    }
}

template <typename Loop>
void resume_jit_handler(Loop* loop, Connection& conn) {
    // HTTP/2 streams suspend/resume through their own path: the response is
    // serialized as frames (not an HTTP/1 byte stream) and the request bytes live
    // in the engine's pending_synth, not recv_buf. The connection-scoped timer
    // machinery is shared (a connection is either h1 or h2), so the drains funnel
    // both here; branch on protocol.
    if (conn.protocol == ConnProtocol::Http2) {
        h2_resume_jit_handler<Loop>(loop, conn);
        return;
    }
    // A yielded handler can resume while still on the keepalive wheel
    // (pure event waits) or after schedule_yield_timer removed it.
    // refresh handles both without double-inserting the intrusive node.
    loop->timer.refresh(&conn, loop->keepalive_timeout);
    auto* fn = conn.pending_handler_fn;
    auto* ctx = conn.jit_ctx();
    ctx->state = conn.handler_state;
    ctx->resume_event_kind = std::to_underlying(conn.resume_event_kind);
    ctx->resume_event_result = conn.resume_event_result;
    auto outcome = invoke_jit_handler(fn,
                                      &conn,
                                      *ctx,
                                      conn.recv_buf.data(),
                                      conn.recv_buf.len(),
                                      /*arena=*/nullptr,
                                      loop);
    handle_jit_outcome<Loop>(loop, conn, outcome, fn, conn.keep_alive);
}

template <typename Loop>
void on_upstream_connected(void* lp, Connection& conn, IoEvent ev);

inline bool fixed_upload_head_timeout_response_is_stable(const Connection& conn,
                                                         const ForwardFailurePolicySpec& policy,
                                                         const u8* response,
                                                         u32 response_len) {
    if (response == nullptr || response_len == 0) return false;
    HttpResponseParser parser;
    ParsedResponse parsed;
    parser.reset();
    parsed.reset();
    if (parser.parse(response, response_len, &parsed) != ParseStatus::Complete ||
        parser.header_end != response_len || parsed.version != HttpVersion::Http11 ||
        parsed.status_code != policy.status_code ||
        parsed.reason.len.value() != policy.reason.len.value() ||
        (policy.reason.len.value() != 0 &&
         __builtin_memcmp(parsed.reason.ptr, policy.reason.ptr, policy.reason.len.to_u64()) != 0) ||
        parsed.content_length_count != 1 || parsed.content_length != policy.body.len.value() ||
        parsed.chunked || parsed.headers_truncated)
        return false;

    decltype(parsed.header_count) server_count = 0;
    decltype(parsed.header_count) date_count = 0;
    decltype(parsed.header_count) content_type_count = 0;
    decltype(parsed.header_count) connection_count = 0;
    for (decltype(parsed.header_count) i = 0; i < parsed.header_count; ++i) {
        const Header& header = parsed.headers[i];
        if (http_header_name_eq_ci(header.name.ptr, header.name.len.value(), "server", 6)) {
            if (server_count != 0) return false;
            server_count = 1;
            if (header.value.len.value() != policy.server.len.value() ||
                (policy.server.len.value() != 0 &&
                 __builtin_memcmp(
                     header.value.ptr, policy.server.ptr, policy.server.len.to_u64()) != 0))
                return false;
        } else if (http_header_name_eq_ci(header.name.ptr, header.name.len.value(), "date", 4)) {
            if (date_count != 0) return false;
            date_count = 1;
            if (header.value.len.value() != 29) return false;
        } else if (http_header_name_eq_ci(
                       header.name.ptr, header.name.len.value(), "content-type", 12)) {
            if (content_type_count != 0) return false;
            content_type_count = 1;
            if (header.value.len.value() != policy.content_type.len.value() ||
                (policy.content_type.len.value() != 0 &&
                 __builtin_memcmp(header.value.ptr,
                                  policy.content_type.ptr,
                                  policy.content_type.len.to_u64()) != 0))
                return false;
        } else if (http_header_name_eq_ci(
                       header.name.ptr, header.name.len.value(), "connection", 10)) {
            if (connection_count != 0) return false;
            connection_count = 1;
            if (header.value.len.value() != 10 ||
                __builtin_memcmp(header.value.ptr, "keep-alive", 10) != 0)
                return false;
        }
    }
    return server_count == 1 && date_count == 1 && content_type_count == 1 &&
           connection_count == 1 && parsed.keep_alive && !parsed.connection_close &&
           conn.keep_alive && conn.req_client_keep_alive;
}

// Retry a failed connect using the request-owned configuration and selection
// policy. The caller must prove no application request bytes have been sent.
// Keep the upstream admission slot; only the failed backend/socket is released.
template <typename Loop>
bool try_connect_next_backend_impl(Loop* loop,
                                   Connection& conn,
                                   const RouteConfig* config,
                                   ForwardLoadBalance load_balance,
                                   Connection::Callback on_connected) {
    if (!config || conn.upstream_idx >= config->upstream_count) return false;
    if constexpr (requires { loop->live_dns_target(config, conn.upstream_idx); })
        if (loop->live_dns_target(config, conn.upstream_idx)) return false;
    const UpstreamTarget& target = config->upstreams[conn.upstream_idx];
    if ((target.minimum_healthy_weight_percent != 0 || target.hc_require_initial_success ||
         target.failover_mask != 0) &&
        !current_health_generation(loop, config))
        return false;
    const u32 kBudget =
        target.addr_count < target.connect_attempts ? target.addr_count : target.connect_attempts;
    detail::BackendCount next_attempt;
    if (conn.upstream_attempts >= kBudget ||
        !next_attempt.try_set((range_int{conn.upstream_attempts} + range_constant<1>()).value()))
        return false;
    if (conn.upstream_backend_idx < target.addr_count) {
        detail::BackendSlot previous;
        if (!previous.try_set(conn.upstream_backend_idx)) return false;
        conn.upstream_attempted_backends |= detail::backend_bit(previous);
    }

    if (conn.upstream_fd >= 0 && !detach_upstream_close(loop, conn)) return false;
    const i32 kFd = UpstreamPool::create_socket();
    if (kFd < 0) return false;
    conn.upstream_fd = kFd;
    conn.upstream_attempts = next_attempt.to<u8>();
    conn.release_backend_active();
    conn.upstream_start_us = monotonic_us();
    conn.set_slots(nullptr, nullptr, nullptr, on_connected);
    const u32 kBackend = select_forward_backend(config,
                                                conn.shard_id,
                                                load_balance,
                                                conn.upstream_idx,
                                                target.addr_count,
                                                conn.upstream_start_us,
                                                conn.upstream_attempted_backends);
    detail::BackendSlot selected_backend;
    if (kBackend >= target.addr_count || !selected_backend.try_set(kBackend)) {
        detach_upstream_close(loop, conn);
        return false;
    }
    conn.upstream_backend_idx = selected_backend.to<u8>();
    conn.upstream_attempted_backends |= detail::backend_bit(selected_backend);
    hold_backend_active(conn, config);
    if (loop->submit_connect(conn, &target.addrs[kBackend], sizeof(target.addrs[kBackend]))) {
        arm_connect_timeout(loop, conn, target);
        return true;
    }
    detach_upstream_close(loop, conn);
    return false;
}

template <typename Loop>
bool try_connect_next_backend(Loop* loop, Connection& conn) {
    return try_connect_next_backend_impl(loop,
                                         conn,
                                         conn.request_config.config_ptr(),
                                         conn.forward_load_balance,
                                         &on_upstream_connected<Loop>);
}

// Any downstream event while the old connect is being retired ends this
// request. In particular a terminal Recv must not be hidden by an empty slot.
template <typename Loop>
void on_connect_retry_downstream(void* lp, Connection& conn, IoEvent ev) {
    auto* loop = static_cast<Loop*>(lp);
    if (ev.result <= 0) {
        loop->close_conn(conn);
    } else if (!ev.more) {
        // Received bytes remain in recv_buf for the normal request/pipeline path.
        if constexpr (requires { conn.pending_ops; }) {
            if (!loop->submit_recv(conn)) loop->close_conn(conn);
        }
    }
}

template <typename Loop>
bool connect_retry_identity_valid(Loop* loop, const Connection& c) {
    if (!c.connect_retry_pending || c.fd < 0 || c.fd != c.connect_retry_downstream_fd ||
        c.handler_gen != c.connect_retry_handler_gen || c.req_start_us == 0 ||
        c.req_start_us != c.connect_retry_req_start_us || c.state != ConnState::Proxying ||
        c.protocol != ConnProtocol::Http11 || c.tls_active || c.proxy_resp_started ||
        c.request_config.config_ptr() != c.connect_retry_config.config_ptr() ||
        !c.request_config.config_ptr() || !loop->config_ptr ||
        loop->config_ptr->config_ptr() != c.request_config.config_ptr() ||
        c.request_config.config_ptr()->http_cache_identity != c.connect_retry_config_identity ||
        c.upstream_idx != c.connect_retry_upstream_idx ||
        c.upstream_slot_held != c.connect_retry_slot_held ||
        c.upstream_slot_uid != c.connect_retry_slot_uid ||
        c.upstream_attempts != c.connect_retry_attempts ||
        c.upstream_backend_idx != c.connect_retry_backend_idx ||
        c.upstream_attempted_backends != c.connect_retry_attempted_backends ||
        loop->is_draining() || c.upstream_episode != c.connect_retry_current_episode ||
        c.on_recv != &on_connect_retry_downstream<Loop> || c.on_send || c.on_upstream_recv ||
        c.on_upstream_send || c.upstream_connect_armed || c.upstream_send_armed ||
        c.upstream_recv_armed || c.upstream_episode_quarantined ||
        c.upstream_idx >= c.request_config.config_ptr()->upstream_count ||
        !request_resendable_from_recv_buf(c))
        return false;
    const auto& target = c.request_config.config_ptr()->upstreams[c.upstream_idx];
    if (target.http2 || target.tls.enabled != c.connect_retry_tls_detached ||
        c.upstream_attempts >= target.connect_attempts || c.upstream_attempts >= target.addr_count)
        return false;
    return true;
}

template <typename Loop>
void resume_connect_retries(Loop* loop, u32 slots) {
    if (!loop->connect_retry_scan_pending) return;
    loop->connect_retry_scan_pending = false;
    ConnectionSlotCount limit;
    if (!limit.try_set(slots)) RUT_TRAP("connect retry scan exceeds connection capacity");
    constexpr auto last_slot = range_constant<kMaxConnectionCapacity>() - range_constant<1>();
    for (ConnectionSlotCount id; id < limit.value(); id = (id + range_constant<1>()).min(limit)) {
        const ConnectionSlotIndex slot = id.min(last_slot);
        Connection& c = loop->conns.data()[slot.index()];
        if (!c.connect_retry_pending) continue;
        if (!connect_retry_identity_valid(loop, c) ||
            monotonic_us() >= c.connect_retry_deadline_us) {
            loop->close_conn(c);
            continue;
        }
        if (c.connect_retry_tls_detached && (c.h1_tls_upstream || c.upstream_fd >= 0)) {
            loop->close_conn(c);
            continue;
        }
        if constexpr (requires { loop->begin_upstream_retirement(c, kUpstreamOpConnect); }) {
            if (!c.connect_retry_tls_detached &&
                (c.upstream_fd < 0 ||
                 c.upstream_retiring_episode != c.connect_retry_retired_episode)) {
                loop->close_conn(c);
                continue;
            }
            if (!c.connect_retry_tls_detached &&
                (c.upstream_retirement_target_owned || c.upstream_retirement_cancel_owned ||
                 c.upstream_retirement_cancel_retry || c.upstream_retirement_active))
                continue;
        }
#if defined(__linux__)
        pollfd peer{c.fd, POLLRDHUP, 0};
        constexpr u64 kPeerClosedMask =
            range_constant<POLLRDHUP>().to_u64() | range_constant<POLLHUP>().to_u64() |
            range_constant<POLLERR>().to_u64() | range_constant<POLLNVAL>().to_u64();
        range_int<0, 0x10000> peer_revents;
        if (::poll(&peer, 1, 0) < 0 || !peer_revents.try_set(peer.revents) ||
            (peer_revents.to_u64() & kPeerClosedMask) != 0) {
            loop->close_conn(c);
            continue;
        }
#endif
        c.connect_retry_pending = false;
        c.connect_retry_config = {};
        c.on_recv = nullptr;
        if (!try_connect_next_backend(loop, c)) loop->close_conn(c);
    }
}

template <typename Loop>
void expire_connect_attempt(Loop* loop, Connection& c) {
    const u32 episode = c.connect_timeout_episode;
    c.connect_timeout_episode = 0;
    // Only the live, pre-send connect can contribute a timeout verdict.
    if (episode == 0 || episode != c.upstream_episode || c.fd < 0 || c.upstream_fd < 0 ||
        c.state != ConnState::Proxying || c.proxy_resp_started ||
        c.on_upstream_send != &on_upstream_connected<Loop>) {
        loop->close_conn(c);
        return;
    }
    // For HTTPS the physical connect belongs to the sidecar, not the owner.
    // Verify that the deadline still names that exact live connect before
    // recording its verdict or detaching it.
    if (c.h1_tls_upstream) {
        Connection* transport = h1_tls_owner_transport(loop, c);
        auto* state = transport ? h1_tls_transport_state(*transport) : nullptr;
        Connection* state_owner = h1_tls_resolve_owner(loop, state);
        if (!state || state_owner != &c || state->owner_upstream_episode != episode || !transport ||
            state->transport_handle != c.h1_tls_upstream || state->ready ||
            transport->upstream_fd != c.upstream_fd ||
            transport->on_upstream_send != &h1_tls_connected<Loop>) {
            loop->close_conn(c);
            return;
        }
        if constexpr (requires { loop->begin_upstream_retirement(c, kUpstreamOpConnect); }) {
            if (!transport->upstream_connect_armed) {
                loop->close_conn(c);
                return;
            }
        }
    }
    record_passive_timeout(loop, c);
    if (!c.request_config.config_ptr() || !loop->config_ptr ||
        loop->config_ptr->config_ptr() != c.request_config.config_ptr() || c.fd < 0 ||
        c.req_start_us == 0 || c.state != ConnState::Proxying ||
        c.protocol != ConnProtocol::Http11 || c.tls_active || c.proxy_resp_started ||
        c.on_upstream_send != &on_upstream_connected<Loop> || c.on_recv || c.on_send ||
        c.on_upstream_recv || c.upstream_idx >= c.request_config.config_ptr()->upstream_count ||
        !request_resendable_from_recv_buf(c) || loop->is_draining()) {
        loop->close_conn(c);
        return;
    }
    if constexpr (requires {
                      loop->live_dns_target(c.request_config.config_ptr(), c.upstream_idx);
                  }) {
        if (loop->live_dns_target(c.request_config.config_ptr(), c.upstream_idx)) {
            loop->close_conn(c);
            return;
        }
    }
    const auto& target = c.request_config.config_ptr()->upstreams[c.upstream_idx];
    if (target.http2 || c.upstream_attempts >= target.connect_attempts ||
        c.upstream_attempts >= target.addr_count) {
        loop->close_conn(c);
        return;
    }
    const u64 now_us = monotonic_us();
    // RUT_INTEGER_RANGE: the monotonic clock and retry deadline use the full u64 range.
    if (add_overflow(now_us, u64{3'000'000}, &c.connect_retry_deadline_us)) {
        loop->close_conn(c);
        return;
    }
    const bool tls = target.tls.enabled;
    if (tls) {
        if (!c.h1_tls_upstream) {
            loop->close_conn(c);
            return;
        }
        h1_tls_detach(loop, c);
    } else if constexpr (requires { loop->begin_upstream_retirement(c, kUpstreamOpConnect); }) {
        if (!loop->begin_upstream_retirement(c, kUpstreamOpConnect)) {
            loop->close_conn(c);
            return;
        }
    } else {
        if (!detach_upstream_close(loop, c)) {
            loop->close_conn(c);
            return;
        }
        // The retry helper accepts an already-detached epoll transport.
    }
    c.connect_retry_pending = true;
    c.connect_retry_tls_detached = tls;
    loop->connect_retry_scan_pending = true;
    c.connect_retry_handler_gen = c.handler_gen;
    c.connect_retry_retired_episode = episode;
    c.connect_retry_current_episode = c.upstream_episode;
    c.connect_retry_downstream_fd = c.fd;
    c.connect_retry_req_start_us = c.req_start_us;
    c.connect_retry_config = c.request_config;
    c.connect_retry_config_identity = c.request_config.config_ptr()->http_cache_identity;
    c.connect_retry_upstream_idx = c.upstream_idx;
    c.connect_retry_slot_held = c.upstream_slot_held;
    c.connect_retry_slot_uid = c.upstream_slot_uid;
    c.connect_retry_attempts = c.upstream_attempts;
    c.connect_retry_backend_idx = c.upstream_backend_idx;
    c.connect_retry_attempted_backends = c.upstream_attempted_backends;
    c.set_slots(&on_connect_retry_downstream<Loop>, nullptr, nullptr, nullptr);
    loop->timer.refresh(&c, 1);
}

// Admit only the first bounded timeout-policy runtime slice: a complete,
// bodyless paired HEAD request has reached the strict upstream-header read and
// the one exact live upstream Recv has produced either no byte or only an
// authoritative retained incomplete prefix. Everything else keeps the
// explicit-policy zero-byte fail-close contract.
template <typename Loop>
inline bool try_prebuilt_strict_read_timeout(Loop* loop, Connection& conn) {
    if constexpr (!requires(Loop* candidate, Connection& c) {
                      candidate->begin_prebuilt_http1_response(
                          c, u8{}, Http1RequestBufferDisposition::ExistingPipeline, u32{});
                  }) {
        return false;
    } else {
        // Ordinary proxy timeout admission is strictly a zero-progress state.
        // The io_uring explicit-deadline extension may additionally consume a
        // private incomplete prefix, but only while this helper can prove the
        // authoritative retained owner itself.  There is deliberately no
        // caller-supplied flag capable of bypassing either proof.
        bool explicit_deadline_expiry = false;
        bool retained_positive_progress = false;
        if constexpr (requires(Loop* candidate, const Connection& c) {
                          Loop::kMaxConns;
                          candidate->conns[0];
                          candidate->response_read_deadline_identity_is_stable(c);
                          candidate->disarm_response_read_deadline(candidate->conns[0]);
                      }) {
            if (conn.response_read_deadline_state == ResponseReadDeadlineState::ExpiryPending &&
                conn.id < connection_capacity_of(*loop) && &loop->conns[conn.id] == &conn &&
                conn.upstream_recv_armed && loop->response_read_deadline_identity_is_stable(conn)) {
                const bool no_progress = conn.upstream_recv_buf.len() == 0 &&
                                         conn.response_read_deadline_progress_generation == 0 &&
                                         conn.response_read_deadline_progress_episode == 0 &&
                                         conn.response_read_deadline_progress_bytes == 0 &&
                                         conn.upstream_start_us != 0;
                retained_positive_progress =
                    conn.upstream_recv_buf.len() != 0 &&
                    conn.response_read_deadline_progress_generation ==
                        conn.response_read_deadline_generation &&
                    conn.response_read_deadline_progress_episode == conn.upstream_episode &&
                    conn.response_read_deadline_progress_bytes ==
                        range_int{conn.upstream_recv_buf.len()}.value() &&
                    conn.upstream_start_us == 0;
                explicit_deadline_expiry = no_progress || retained_positive_progress;
            }
        }
        const bool ordinary_zero_progress = conn.response_read_deadline_owner_is_neutral() &&
                                            conn.upstream_recv_buf.len() == 0 &&
                                            conn.upstream_start_us != 0;
        if (!explicit_deadline_expiry && !ordinary_zero_progress) return false;

        const RouteConfig* config = conn.request_config.config_ptr();
        if (config == nullptr || conn.response_policy_id == 0 || conn.failure_policy_id == 0 ||
            conn.timeout_failure_policy_id == 0 ||
            !config->response_policy_id_is_valid(conn.response_policy_id) ||
            !config->failure_policy_id_is_valid(conn.failure_policy_id) ||
            !config->timeout_failure_policy_id_is_valid(conn.timeout_failure_policy_id))
            return false;

        const auto& response =
            config->response_policies[(range_int{conn.response_policy_id} - range_constant<1>())
                                          .max(range_constant<0>())
                                          .index()];
        const auto& failure =
            config->failure_policies[(range_int{conn.failure_policy_id} - range_constant<1>())
                                         .max(range_constant<0>())
                                         .index()];
        const auto& timeout =
            config
                ->failure_policies[(range_int{conn.timeout_failure_policy_id} - range_constant<1>())
                                       .max(range_constant<0>())
                                       .index()];
        const ResponseReadDeadlineProfile profile =
            explicit_deadline_expiry ? conn.response_read_deadline_profile
                                     : ResponseReadDeadlineProfile::HeaderOnlyHead;
        const bool fixed_upload_head =
            profile == ResponseReadDeadlineProfile::FixedContentLengthUploadHeaderOnlyHead;
        const bool suppress_body = response_read_deadline_profile_suppresses_head(profile);
        const bool profile_modes_match =
            suppress_body
                ? response.head_mode == ResponsePolicyHeadMode::SuppressBody &&
                      failure.head_mode == FailurePolicyHeadMode::SuppressBody &&
                      timeout.head_mode == FailurePolicyHeadMode::SuppressBody &&
                      conn.response_policy_suppress_body && conn.failure_policy_suppress_body
                : (profile == ResponseReadDeadlineProfile::BodylessNonHeadContentLengthZero ||
                   response_read_deadline_profile_is_fixed_upload(profile)) &&
                      response.head_mode == ResponsePolicyHeadMode::Reject &&
                      failure.head_mode == FailurePolicyHeadMode::Reject &&
                      timeout.head_mode == FailurePolicyHeadMode::Reject &&
                      !conn.response_policy_suppress_body && !conn.failure_policy_suppress_body;
        if (response.version != ResponsePolicyVersion::Http11 ||
            response.framing != ResponsePolicyFraming::ContentLength ||
            response.connection != ResponsePolicyConnection::Request ||
            failure.version != ForwardFailurePolicyVersion::Http11 ||
            failure.status_code != kStatusBadGateway ||
            failure.connection != ForwardFailurePolicyConnection::Request ||
            timeout.version != ForwardFailurePolicyVersion::Http11 ||
            timeout.connection != ForwardFailurePolicyConnection::Request || !profile_modes_match)
            return false;

        // The original request bytes were removed after the complete upload, so
        // use the pinned admission latch plus captured request facts instead of
        // re-running response_policy_suppress_head_admitted against recv_buf.
        const bool fixed_upload = response_read_deadline_profile_is_fixed_upload(profile);
        const bool pipeline_generation_stable =
            ordinary_zero_progress || http1_pipeline_request_generation_upload_active_is_stable(
                                          conn,
                                          conn.response_read_deadline_upload,
                                          profile,
                                          conn.response_read_deadline_buffering,
                                          conn.req_method,
                                          conn.response_read_deadline_route_method);
        const bool header_only_head_explicit_close =
            profile == ResponseReadDeadlineProfile::HeaderOnlyHead &&
            conn.response_read_deadline_upload.downstream_close &&
            header_only_head_explicit_close_arm_is_stable(
                conn,
                conn.response_read_deadline_upload,
                config,
                conn.response_read_deadline_bundle_id,
                ResponseReadDeadlineOwnerPhase::ActiveAfterCopy,
                &on_upstream_response<Loop>);
        const bool header_only_head_keep_alive =
            profile == ResponseReadDeadlineProfile::HeaderOnlyHead &&
            !conn.response_read_deadline_upload.downstream_close &&
            header_only_head_keep_alive_arm_is_stable(
                conn,
                conn.response_read_deadline_upload,
                config,
                conn.response_read_deadline_bundle_id,
                ResponseReadDeadlineOwnerPhase::ActiveAfterCopy,
                &on_upstream_response<Loop>);
        const bool tls_timeout_transport =
            !conn.tls_active || (response_read_deadline_tls_output_is_settled(conn) &&
                                 tls_recv_callback_is_current<Loop>(conn));
        if (conn.protocol != ConnProtocol::Http11 || !tls_timeout_transport ||
            conn.req_http_version != std::to_underlying(HttpVersion::Http11) ||
            ((response_read_deadline_profile_suppresses_head(profile) &&
              conn.req_method != std::to_underlying(LogHttpMethod::Head)) ||
             (profile == ResponseReadDeadlineProfile::BodylessNonHeadContentLengthZero &&
              (!response_read_deadline_non_head_method_admitted(conn.req_method) ||
               conn.response_read_deadline_method != conn.req_method ||
               !response_read_deadline_route_method_matches(
                   conn.response_read_deadline_method,
                   conn.response_read_deadline_route_method))) ||
             (fixed_upload &&
              (!response_read_deadline_fixed_upload_profile_method_admitted(
                   profile, conn.req_method, conn.response_read_deadline_buffering) ||
               conn.response_read_deadline_method != conn.req_method ||
               !response_read_deadline_fixed_upload_proof_is_stable(
                   conn, conn.response_read_deadline_upload)))) ||
            (!conn.keep_alive && !header_only_head_explicit_close) ||
            !response_read_deadline_persistence_owner_is_stable(
                conn, conn.response_read_deadline_upload) ||
            (!fixed_upload && conn.req_client_has_content_length) ||
            conn.req_client_has_transfer_encoding || conn.req_client_has_te ||
            conn.req_client_has_expect || conn.req_client_has_upgrade_header ||
            conn.req_malformed || conn.req_wants_upgrade || conn.req_path_canon.ptr == nullptr ||
            (fixed_upload ? conn.req_body_mode != BodyMode::ContentLength ||
                                conn.req_body_remaining != 0 || !conn.request_body_fully_buffered
                          : conn.req_body_mode != BodyMode::None || conn.req_body_remaining != 0 ||
                                conn.request_body_fully_buffered) ||
            conn.req_body_streamed || conn.req_header_override_count != 0 ||
            conn.req_header_override_overflow || conn.resp_header_mutation_count != 0 ||
            conn.resp_header_mutation_pending_count != 0 ||
            conn.resp_header_mutation_pending_overflow || conn.resp_header_mutation_overflow)
            return false;

        const bool recv_slot_stable = conn.tls_active ? tls_recv_callback_is_current<Loop>(conn) &&
                                                            conn.tls_pending_on_recv == nullptr
                                                      : conn.on_recv == nullptr;
        if (conn.state != ConnState::Proxying || conn.req_start_us == 0 || conn.epoch_held ||
            loop->is_draining() || conn.is_health_probe || conn.pending_handler_fn != nullptr ||
            conn.yield_armed || conn.yield_timeout_armed || conn.throttle_paused ||
            conn.upstream_abandoned || !response_read_deadline_upstream_reuse_is_stable(conn) ||
            !conn.request_upload_complete || conn.upstream_request_incomplete ||
            conn.proxy_resp_started || conn.resp_status != 0 ||
            conn.resp_body_mode != BodyMode::None || conn.resp_body_remaining != 0 ||
            conn.resp_body_sent != 0 || conn.upstream_send_len != 0 || conn.send_progress != 0 ||
            conn.send_armed || conn.on_send != nullptr || !recv_slot_stable ||
            conn.response_header_buf.is_released() || !conn.response_header_buf.valid() ||
            conn.response_header_buf.len() != 0 || conn.upstream_fd < 0 ||
            !valid_upstream_episode(conn.upstream_episode) || conn.upstream_episode_quarantined ||
            !conn.upstream_recv_armed || conn.on_upstream_recv != &on_upstream_response<Loop> ||
            conn.upstream_connect_armed || conn.upstream_send_armed ||
            conn.on_upstream_send != nullptr || conn.retry_req_send_len != 0 ||
            (!fixed_upload && conn.response_mutations_snapshotted) ||
            (!pipeline_generation_stable && !header_only_head_explicit_close &&
             !header_only_head_keep_alive) ||
            conn.recv_paused_for_send || conn.recv_pause_cancel_pending ||
            conn.recv_pause_rearm_pending || conn.upstream_recv_paused_for_send ||
            conn.upstream_recv_pause_cancel_pending || conn.upstream_recv_pause_rearm_pending ||
            conn.upstream_recv_cancel_inflight || conn.upstream_recv_terminal_stale ||
            conn.upstream_retirement_active || conn.upstream_retirement_target_owned != 0 ||
            conn.upstream_retirement_cancel_owned != 0 ||
            conn.upstream_retirement_cancel_retry != 0 || conn.upstream_close_episode != 0 ||
            conn.upstream_close_target_owned != 0 || conn.upstream_close_cancel_owned != 0 ||
            conn.upstream_close_pause_cancel_owned || conn.http1_boundary_deferred ||
            conn.http1_boundary_ready || conn.http1_boundary_successor_episode != 0 ||
            conn.http1_prebuilt_wait != 0 ||
            conn.http1_prebuilt_disposition != Http1RequestBufferDisposition::None ||
            conn.http1_prebuilt_request_prefix_len != 0 ||
            conn.pending_ops != (conn.recv_armed ? 2u : 1u) || loop->keepalive_timeout == 0 ||
            loop->keepalive_timeout >= TimerWheel::kSlots)
            return false;

        if (fixed_upload_head &&
            !fixed_upload_head_success_proof_is_stable(conn,
                                                       conn.response_read_deadline_upload,
                                                       config,
                                                       conn.response_read_deadline_bundle_id,
                                                       profile,
                                                       conn.response_read_deadline_buffering,
                                                       conn.response_read_deadline_method,
                                                       conn.response_read_deadline_route_method))
            return false;

        if (retained_positive_progress) {
            HttpResponseParser origin_parser;
            ParsedResponse origin_response;
            origin_parser.reset();
            origin_response.reset();
            if (origin_parser.parse(conn.upstream_recv_buf.data(),
                                    conn.upstream_recv_buf.len(),
                                    &origin_response) != ParseStatus::Incomplete)
                return false;
        }

        if (conn.upstream_idx >= config->upstream_count) return false;
        const auto& target = config->upstreams[conn.upstream_idx];
        const bool exact_slot =
            target.max_inflight == 0
                ? !conn.upstream_slot_held
                : conn.upstream_slot_held && conn.upstream_slot_uid == conn.upstream_idx;
        if (!exact_slot) return false;

        u8 scratch[SlicePool::kSliceSize];
        u32 response_len = 0;
        if (!build_timeout_failure_policy_response(
                conn, *config, suppress_body, scratch, sizeof(scratch), &response_len) ||
            response_len == 0 ||
            range_int{response_len}.value() > conn.response_header_buf.capacity())
            return false;

        HttpResponseParser timeout_parser;
        ParsedResponse timeout_response;
        timeout_parser.reset();
        timeout_response.reset();
        if (timeout_parser.parse(scratch, response_len, &timeout_response) !=
                ParseStatus::Complete ||
            timeout_response.version != HttpVersion::Http11 ||
            timeout_response.status_code != timeout.status_code ||
            timeout_response.reason.len.value() != timeout.reason.len.value() ||
            (timeout.reason.len.value() != 0 &&
             __builtin_memcmp(timeout_response.reason.ptr,
                              timeout.reason.ptr,
                              timeout.reason.len.to_u64()) != 0) ||
            timeout_response.content_length_count != 1 ||
            timeout_response.content_length != timeout.body.len.value() ||
            timeout_response.chunked || timeout_response.headers_truncated ||
            timeout_parser.header_end > response_len ||
            (suppress_body ? timeout_parser.header_end != response_len
                           : timeout_response.content_length !=
                                 (range_int{response_len} - range_int{timeout_parser.header_end})
                                     .max(range_constant<0>())
                                     .value()))
            return false;
        if (fixed_upload_head &&
            !fixed_upload_head_timeout_response_is_stable(conn, timeout, scratch, response_len))
            return false;

        // Capture the complete immutable response owner before removing the
        // live deadline.  D2 validates these fields again before publishing a
        // byte, independently of the header parser's transient views.
        if (explicit_deadline_expiry) {
            u32 physical_timeout_body_len = 0;
            if (!timeout.body.len.to(&physical_timeout_body_len)) return false;
            conn.http1_prebuilt_response_layout =
                suppress_body ? Http1PrebuiltResponseLayout::HeaderOnlyHead
                              : Http1PrebuiltResponseLayout::FullContentLengthNonHead;
            conn.http1_prebuilt_response_purpose =
                Http1PrebuiltResponsePurpose::ResponseReadTimeout;
            conn.http1_prebuilt_deadline_profile = profile;
            conn.http1_prebuilt_deadline_method = conn.response_read_deadline_method;
            conn.http1_prebuilt_deadline_route_method = conn.response_read_deadline_route_method;
            conn.http1_prebuilt_deadline_generation = conn.response_read_deadline_generation;
            conn.http1_prebuilt_deadline_bundle_id = conn.response_read_deadline_bundle_id;
            conn.http1_prebuilt_deadline_config.set_borrowed(config);
            conn.http1_prebuilt_deadline_upload = conn.response_read_deadline_upload;
            conn.http1_prebuilt_header_end = timeout_parser.header_end;
            conn.http1_prebuilt_total_len = response_len;
            conn.http1_prebuilt_body_len =
                (fixed_upload_head || header_only_head_explicit_close ||
                 header_only_head_keep_alive)
                    ? physical_timeout_body_len
                    : (range_int{response_len} - range_int{timeout_parser.header_end})
                          .max(range_constant<0>())
                          .to<decltype(conn.http1_prebuilt_body_len)>();
            conn.http1_prebuilt_status = timeout.status_code;
        }

        // All admission and response construction checks above are read-only.
        // Only now may an explicit-deadline expiry consume its private prefix
        // and retained proof before entering the existing D1/D2 path.
        if (explicit_deadline_expiry) {
            if (retained_positive_progress) conn.upstream_recv_buf.reset();
            // Reuse was admitted under the live bounded GET proof. The timeout
            // consumes that proof and closes the origin through D1/D2; no retry
            // or pool return may survive into the prebuilt response owner.
            if (bounded_get_upstream_reuse_is_admitted(conn)) conn.upstream_reused = false;
            loop->disarm_response_read_deadline(conn);
        }

        conn.response_header_buf.reset();
        if (conn.response_header_buf.write(scratch, response_len) != response_len) {
            loop->close_conn(conn);
            return true;
        }
        conn.resp_status = timeout.status_code;
        conn.resp_body_mode = BodyMode::None;
        conn.resp_body_remaining = 0;
        conn.resp_body_sent = suppress_body ? 0 : conn.http1_prebuilt_body_len;
        conn.upstream_send_len = 0;
        if (!loop->begin_prebuilt_http1_response(conn,
                                                 kUpstreamOpRecv,
                                                 Http1RequestBufferDisposition::ExistingPipeline,
                                                 conn.retry_req_send_len)) {
            if (conn.fd >= 0) loop->close_conn(conn);
            return true;
        }

        // This D2 originates from the wheel expiry itself, whose tick removed
        // the node before entering this helper. Bound a stuck HeaderSend or
        // retirement without changing the generic parser-error D2 timer policy.
        loop->timer.refresh(&conn, loop->keepalive_timeout);
        return true;
    }
}

// Handle a proxying connection past its upstream deadline (only while
// proxy_resp_started is false). Explicit timeout policy uses the bounded
// Recv-only D1/D2 path above; policy-free traffic retains the legacy 504.
template <typename Loop>
void respond_upstream_timeout(Loop* loop, Connection& conn) {
    record_passive_timeout(loop, conn);
    // The additive timeout-policy metadata now has one bounded runtime caller:
    // Recv-only, read-before-bytes paired HEAD through D1/D2. Never silently
    // substitute the legacy hard-coded 504 (or the default 502) outside it:
    // unsupported explicit-policy phases close with zero downstream bytes.
    if (conn.response_read_deadline_state != ResponseReadDeadlineState::None) {
        if (conn.response_read_deadline_state == ResponseReadDeadlineState::ExpiryPending &&
            conn.timeout_failure_policy_id != 0 && try_prebuilt_strict_read_timeout(loop, conn))
            return;
        if (conn.fd >= 0) loop->close_conn(conn);
        return;
    }
    if (conn.timeout_failure_policy_id != 0) {
        if (!try_prebuilt_strict_read_timeout(loop, conn) && conn.fd >= 0) loop->close_conn(conn);
        return;
    }
    // Paired timeout states outside the exact configured Recv-only slice can
    // still own connect/send or other unsupported transport phases. Let
    // close_conn's exact ledger drain them without publishing bytes.
    if (conn.failure_policy_suppress_body) {
        loop->close_conn(conn);
        return;
    }
    conn.response_header_timeout_armed = false;
    const bool no_upstream_response_bytes = conn.upstream_recv_buf.len() == 0;
    detach_upstream_close(loop, conn);
    conn.upstream_abandoned = true;
    const bool policy_free_http1_timeout =
        conn.protocol == ConnProtocol::Http11 && conn.failure_policy_id == 0 &&
        conn.timeout_failure_policy_id == 0 && no_upstream_response_bytes;
    bool serialized = false;
    bool mutation_failure = policy_free_http1_timeout && (conn.resp_header_mutation_count != 0 ||
                                                          conn.resp_header_mutation_overflow);
    if (mutation_failure) {
        const u8* source =
            conn.response_mutations_snapshotted ? conn.send_buf.data() : conn.recv_buf.data();
        const u32 source_len =
            conn.response_mutations_snapshotted ? conn.send_buf.len() : conn.recv_buf.len();
        if (!conn.resp_header_mutation_overflow && conn.response_header_buf.valid() &&
            conn.stabilize_response_mutations(source, source_len)) {
            constexpr u32 kMaxEffectiveHeaders =
                (range_constant<RouteConfig::kMaxHeadersPerSet>() +
                 range_constant<Connection::kMaxRespHeaderMutations>())
                    .to<decltype(Connection::local_response_size)>();
            ResponseHeaderKV headers[kMaxEffectiveHeaders];
            u32 header_count = 0;
            if (collect_effective_response_headers(conn,
                                                   conn.request_config.config_ptr(),
                                                   0,
                                                   headers,
                                                   kMaxEffectiveHeaders,
                                                   &header_count)) {
                const bool formatted =
                    format_response_with_body_and_headers(conn,
                                                          504,
                                                          "Gateway Timeout",
                                                          sizeof("Gateway Timeout") - 1,
                                                          headers,
                                                          header_count,
                                                          false,
                                                          true,
                                                          false,
                                                          http1_request_is_head(conn),
                                                          http1_request_is_head(conn));
                if (formatted) {
                    mutation_failure = false;
                    serialized = true;
                }
            }
        }
    }
    if (mutation_failure) {
        conn.send_buf.reset();
        conn.keep_alive = false;
        conn.resp_status = kStatusInternalServerError;
        format_static_response(conn, 500, /*keep_alive=*/false, http1_request_is_head(conn));
        conn.transition_to_sending(&on_response_sent<Loop>);
        if (!loop->submit_send(conn, conn.send_buf.data(), conn.send_buf.len()))
            close_conn_if_live(loop, conn);
        return;
    }
    if (!serialized) {
        static const char k504[] =
            "HTTP/1.1 504 Gateway Timeout\r\n"
            "Content-Length: 15\r\n"
            "Connection: close\r\n"
            "\r\n"
            "Gateway Timeout";
        conn.send_buf.reset();
        if (http1_request_is_head(conn)) {
            conn.send_buf.append_up_to_capacity(
                reinterpret_cast<const u8*>(k504),
                (range_int<sizeof(k504), __int128_t{sizeof(k504)} + 1>{} -
                 range_int<sizeof("Gateway Timeout"), __int128_t{sizeof("Gateway Timeout")} + 1>{})
                    .template to<i64>());
        } else {
            conn.send_buf.append_up_to_capacity(reinterpret_cast<const u8*>(k504),
                                                sizeof(k504) - 1);
        }
    }
    conn.keep_alive = false;
    conn.resp_status = 504;
    conn.transition_to_sending(&on_response_sent<Loop>);
    if (!loop->submit_send(conn, conn.send_buf.data(), conn.send_buf.len()))
        close_conn_if_live(loop, conn);
}

template <typename Loop>
void expire_upstream_write_idle(Loop* loop, Connection& conn) {
    // An early origin response may already own publication. Do not replace it
    // with a timeout; the normal close ledger keeps any outstanding buffers.
    if (conn.proxy_resp_started || conn.upstream_recv_buf.len() != 0 || conn.fd < 0 ||
        conn.upstream_fd < 0) {
        loop->close_conn(conn);
        return;
    }
    conn.upstream_request_incomplete = true;
    conn.request_upload_complete = false;
    if constexpr (requires { loop->begin_upstream_retirement(conn, kUpstreamOpSend); }) {
        record_passive_timeout(loop, conn);
        u8 targets = kUpstreamOpSend;
        if (conn.upstream_recv_armed) targets |= kUpstreamOpRecv;
        if (!loop->begin_upstream_retirement(conn, targets)) {
            loop->close_conn(conn);
            return;
        }
        // The ledger retains the kernel's old buffer references until every
        // target and cancellation completion drains. Detach before formatting
        // the 504 so the old attempt cannot be counted twice or reused.
        detach_upstream_close(loop, conn);
    }
    respond_upstream_timeout(loop, conn);
}

// STOPGAP, not streaming. A downstream recv CQE did not fit in recv_buf while the
// request body was still being forwarded upstream (io_uring: wait() copies
// min(nbytes, room) and drops the rest, reporting -ENOBUFS), so the body can no
// longer be forwarded intact. Answer 413 + Connection: close instead of hanging or
// closing silently; never forward a truncated body.
//
// Effective limit on io_uring: a body that arrives faster than the upstream send
// drains the 16 KiB recv_buf slice gets 413, e.g. a one-write client body above
// ~16 KiB (curl --data-binary at 20 KB / 100 KB / 1 MiB -> 413), and a paced client
// to a slow origin once a resume lets the multishot pull its whole backlog at once.
// Bodies that fit (one write up to ~16 KiB) and uploads that stay paced below the
// drain rate are forwarded byte-exact. Lossless streaming (a per-connection
// parked-CQE FIFO in wait()) is tracked as a follow-up and will lift this ceiling.
//
// An upstream that already answered (early 401 and the like) keeps priority: its
// buffered response is delivered through the existing early-response path and the
// rest of the body is dropped, instead of being replaced by our 413. Best effort
// only: the overflow CQE usually lands before the upstream's reply is read, in
// which case the 413 still wins.
//
// Same admission shape as respond_upstream_timeout (plain, policy-free proxying
// before any response byte); anything else keeps the plain close.
template <typename Loop>
bool pause_recv_for_lossy_request_successor(Loop* loop, Connection& conn) {
    conn.recv_paused_for_send = true;
    conn.recv_pause_rearm_pending = false;
    if (!conn.recv_armed || conn.recv_pause_cancel_pending || conn.recv_pause_target_inflight)
        return true;
    if constexpr (requires(Loop* lp, Connection& c) { lp->pause_recv(c); }) {
        return loop->pause_recv(conn);
    } else if constexpr (loop_backend_async_io<Loop>()) {
        return false;
    }
    return true;
}

template <typename Loop>
void respond_request_body_overflow(Loop* loop, Connection& conn) {
    bool complete_early_response = false;
    bool upgrade_response_101 = false;
    const bool final_body_send_inflight = final_request_body_send_inflight<Loop>(conn);
    if (conn.upstream_recv_buf.len() > 0) {
        HttpResponseParser parser;
        ParsedResponse response;
        const u8* probe_data = conn.upstream_recv_buf.data();
        Http1BufferExtent probe_len = range_int{conn.upstream_recv_buf.len()};
        for (; probe_len != 0;) {
            parser.reset();
            response.reset();
            if (parser.parse(probe_data, probe_len.value(), &response) != ParseStatus::Complete)
                break;
            const auto header = range_int{parser.header_end};
            if (header > probe_len.value()) break;
            const auto remaining = (probe_len - header).max(range_constant<0>());
            const bool response_bodyless =
                conn.req_method == std::to_underlying(LogHttpMethod::Head) ||
                response.status_code == 204 || response.status_code == 205 ||
                response.status_code == 304;
            if (response.status_code >= 200 && response.has_content_length && !response_bodyless &&
                remaining < response.content_length)
                break;
            if (response.status_code == 101 || response.status_code >= 200) {
                complete_early_response = true;
                upgrade_response_101 = response.status_code == 101;
                break;
            }
            range_int<1, UINT32_MAX> start;
            if (remaining == 0 || !start.try_set(header.value())) break;
            probe_data += start.index();
            probe_len = remaining;
        }
    }
    // A 101 commits the Upgrade tunnel, so a lossy successor cannot be
    // admitted with missing protocol bytes. A complete non-101 response keeps
    // the ordinary response owner and may safely drain the abandoned request.
    if (conn.req_wants_upgrade && (!complete_early_response || upgrade_response_101)) {
        loop->close_conn(conn);
        return;
    }
    if (!final_body_send_inflight && conn.state == ConnState::Proxying &&
        !conn.proxy_resp_started && !conn.upstream_abandoned &&
        (complete_early_response ||
         conn.on_upstream_send == &on_body_send_with_early_response<Loop>)) {
        // The upstream send completion (on_request_body_sent / on_upstream_request_sent /
        // on_body_send_with_early_response) picks the buffered response up and marks
        // the upload abandoned. Nothing more to forward, nothing to reject.
        conn.req_body_lossy_successor = true;
        conn.keep_alive = false;
        if (!pause_recv_for_lossy_request_successor(loop, conn)) loop->close_conn(conn);
        return;
    }
    const bool intermediate_body_send_owner =
        conn.state == ConnState::Proxying && conn.upstream_send_armed &&
        conn.on_upstream_send == &on_request_body_sent<Loop> && !conn.upstream_abandoned &&
        conn.req_initial_send_len >= 0 &&
        conn.req_initial_send_len <= range_int{conn.recv_buf.len()}.value();
    // Probe only the bytes beyond the in-flight send. The completion callback
    // still owns the live parser and must advance it exactly once.
    auto suffix_completes_body = [&]() {
        Http1BufferExtent initial, suffix;
        if (!initial.try_set(conn.req_initial_send_len) ||
            !suffix.try_set((range_int{conn.recv_buf.len()} - initial).value()))
            return false;
        if (conn.req_body_mode == BodyMode::ContentLength) return suffix >= conn.req_body_remaining;
        if (conn.req_body_mode != BodyMode::Chunked) return false;
        ChunkedParser probe = conn.req_chunk_parser;
        if (probe.state == ChunkedParser::State::Complete) return true;
        range_int<0, UINT32_MAX> start;
        if (suffix == 0 || !start.try_set(initial.value())) return false;
        Http1BufferExtent consumed;
        return scan_request_chunks(
                   probe, conn.recv_buf.data() + start.index(), suffix, &consumed) ==
               ChunkStatus::Done;
    };
    if (intermediate_body_send_owner && suffix_completes_body()) {
        conn.req_body_lossy_successor = true;
        conn.keep_alive = false;
        if (!pause_recv_for_lossy_request_successor(loop, conn)) loop->close_conn(conn);
        return;
    }
    // The final request-body send owns completion of the origin response even
    // when recv_buf contains only a partial or empty response prefix. Preserve
    // that owner so on_request_body_sent can finish the response and close.
    if (final_body_send_inflight) {
        conn.req_body_lossy_successor = true;
        conn.keep_alive = false;
        if (!pause_recv_for_lossy_request_successor(loop, conn)) loop->close_conn(conn);
        return;
    }
    if (conn.retry_req_send_len == 0 && conn.upstream_connect_armed &&
        conn.on_upstream_send == &on_upstream_connected<Loop>)
        refresh_initial_connect_request_boundary(conn);
    if (initial_connect_request_owner<Loop>(conn)) {
        conn.req_body_lossy_successor = true;
        conn.keep_alive = false;
        if (!pause_recv_for_lossy_request_successor(loop, conn)) loop->close_conn(conn);
        return;
    }
    // The body counters are advanced only when the in-flight send completes. If
    // the copied prefix already contains this request's complete Content-Length,
    // preserve that request and close after its response; only the pipelined
    // successor was lost in the overflowing CQE.
    if (initial_request_send_owner<Loop>(conn) && conn.req_body_mode == BodyMode::ContentLength &&
        conn.req_content_length != 0 && conn.req_header_end <= conn.recv_buf.len() &&
        conn.req_content_length <= range_int{conn.recv_buf.len()}.template to<i64>() -
                                       range_int{conn.req_header_end}.template to<i64>()) {
        // The initial upstream send still owns completion. Keep the buffered
        // current-request bytes available for that send and discard any lossy
        // successor after its completion; do not publish upload completion yet.
        conn.request_upload_complete = false;
        conn.req_body_lossy_successor = true;
        conn.keep_alive = false;
        if (!pause_recv_for_lossy_request_successor(loop, conn)) loop->close_conn(conn);
        return;
    }
    if (initial_request_send_owner<Loop>(conn) && conn.req_body_mode == BodyMode::None &&
        conn.req_initial_send_len <= range_int{conn.recv_buf.len()}.value()) {
        conn.request_upload_complete = false;
        conn.req_body_lossy_successor = true;
        conn.keep_alive = false;
        if (!pause_recv_for_lossy_request_successor(loop, conn)) loop->close_conn(conn);
        return;
    }
    if (initial_request_send_owner<Loop>(conn) && conn.req_body_mode == BodyMode::Chunked &&
        suffix_completes_body()) {
        conn.req_body_lossy_successor = true;
        conn.keep_alive = false;
        if (!pause_recv_for_lossy_request_successor(loop, conn)) loop->close_conn(conn);
        return;
    }
    // The initial send may have completed in an earlier CQE in this batch. A
    // later lossy recv then belongs solely to a pipelined successor while the
    // complete current request is already owned by the upstream response
    // callback. Preserve that response and close after it drains.
    if (completed_request_waiting_response_owner<Loop>(conn)) {
        conn.req_body_lossy_successor = true;
        conn.keep_alive = false;
        conn.reset_request_receive_buffer();
        conn.pipeline_stash_len = 0;
        if (conn.retry_req_send_len == 0)
            conn.send_buf.reset();
        else
            conn.send_buf.set_len(conn.retry_req_send_len);
        if (!pause_recv_for_lossy_request_successor(loop, conn)) loop->close_conn(conn);
        return;
    }
    conn.req_body_overflow_rejected = true;
    if (conn.state != ConnState::Proxying || conn.proxy_resp_started ||
        conn.response_read_deadline_state != ResponseReadDeadlineState::None ||
        conn.timeout_failure_policy_id != 0 || conn.failure_policy_suppress_body) {
        loop->close_conn(conn);
        return;
    }
    if constexpr (requires(Loop* candidate, Connection& c) { candidate->pause_recv(c); }) {
        // Plaintext io_uring still has a live multishot client recv here. Cancel
        // it before publishing 413 so repeated overflow CQEs cannot keep the
        // request alive or refresh its timeout. TLS owns its receive path and
        // may need WANT_READ while producing the 413, so leave it untouched.
        if (!conn.uses_iouring_tls() && conn.recv_armed && !loop->pause_recv(conn)) {
            loop->close_conn(conn);
            return;
        }
    }
    detach_upstream_close(loop, conn);
    conn.upstream_abandoned = true;
    static const char k413[] =
        "HTTP/1.1 413 Payload Too Large\r\n"
        "Content-Length: 17\r\n"
        "Connection: close\r\n"
        "\r\n"
        "Payload Too Large";
    conn.send_buf.reset();
    if (http1_request_is_head(conn)) {
        conn.send_buf.append_up_to_capacity(
            reinterpret_cast<const u8*>(k413),
            (range_int<sizeof(k413), __int128_t{sizeof(k413)} + 1>{} -
             range_int<sizeof("Payload Too Large"), __int128_t{sizeof("Payload Too Large")} + 1>{})
                .template to<i64>());
    } else {
        conn.send_buf.append_up_to_capacity(reinterpret_cast<const u8*>(k413), sizeof(k413) - 1);
    }
    conn.keep_alive = false;
    conn.resp_status = 413;
    conn.transition_to_sending(&on_response_sent<Loop>);
    if (!loop->submit_send(conn, conn.send_buf.data(), conn.send_buf.len()) && conn.fd >= 0)
        loop->close_conn(conn);
}

template <typename Loop>
void resume_request_body_tls_overflow(Loop* loop, Connection& conn) {
    if (!conn.tls_recv_overflow_resume_pending() || !conn.tls_active || conn.tls_out_inflight ||
        conn.tls_recv_overflow_prefix_size() > conn.tls_in_buf.len()) {
        loop->close_conn(conn);
        return;
    }
    if (conn.tls_recv_overflow_prefix_size() == 0) {
        conn.set_tls_recv_overflow_resume_pending(false);
        respond_request_body_overflow<Loop>(loop, conn);
        return;
    }
    const i32 fd = conn.fd;
    const u32 handler_generation = conn.handler_gen;
    const u32 send_owner_generation = conn.tls_send_owner_generation;
    if (conn.tls_recv_overflow_prefix_size() < conn.tls_in_buf.len())
        conn.tls_in_buf.set_len(conn.tls_recv_overflow_prefix_size());
    const bool processed = loop->process_buffered_tls_input(conn);
    if (conn.tls_out_inflight) {
        const bool current_raw_owner = [&]() {
            if constexpr (requires(Loop* candidate, Connection& c) {
                              candidate->tls_ciphertext_send_is_current(c);
                          }) {
                return loop->tls_ciphertext_send_is_current(conn);
            }
            return false;
        }();
        if (conn.tls_active && conn.fd == fd && conn.handler_gen == handler_generation &&
            conn.tls_send_owner_generation == send_owner_generation && current_raw_owner) {
            // tls_process can either be blocked behind a control flight or
            // produce another control flight while consuming this prefix. Keep
            // the classification parked until the current raw owner drains.
            conn.set_tls_recv_overflow_prefix_size(conn.tls_in_buf.len());
            return;
        }
        conn.set_tls_recv_overflow_resume_pending(false);
        conn.tls_recv_overflow_prefix_len = 0;
        loop->close_conn(conn);
        return;
    }
    if (!processed) {
        conn.set_tls_recv_overflow_resume_pending(false);
        conn.tls_recv_overflow_prefix_len = 0;
        loop->close_conn(conn);
        return;
    }
    if (!conn.tls_active || conn.fd != fd || conn.handler_gen != handler_generation ||
        conn.tls_send_owner_generation != send_owner_generation)
        return;
    if (conn.tls_in_buf.len() != 0) conn.tls_in_buf.reset();
    conn.set_tls_recv_overflow_resume_pending(false);
    conn.tls_recv_overflow_prefix_len = 0;
    respond_request_body_overflow<Loop>(loop, conn);
}

namespace detail {
// Moving the tail invalidates any source borrowed from the same slice.
[[nodiscard]] inline bool request_edit_source_stable(const Connection& conn, Str source) {
    if (source.len == 0) return true;
    uintptr_t buffer_end = 0, source_end = 0;
    return source.ptr &&
           raw_byte_span_address_end(
               conn.recv_buf.data(),
               range_int{conn.recv_buf.capacity()}.max(range_constant<0>()).to_u64(),
               &buffer_end) &&
           raw_byte_span_address_end(source.ptr, source.len.to_u64(), &source_end) &&
           (reinterpret_cast<uintptr_t>(source.ptr) >= buffer_end ||
            source_end <= reinterpret_cast<uintptr_t>(conn.recv_buf.data()));
}

// Replace [start, end) inside the request header. Move the entire remaining
// slice, including any buffered body, pipelined request or WebSocket frame.
// The caller writes the inserted bytes only after all boundaries are checked.
[[nodiscard]] inline bool splice_request_span(Connection& conn,
                                              Http1BufferExtent start,
                                              Http1BufferExtent end,
                                              Http1BufferExtent inserted) {
    const auto total = range_int{conn.recv_buf.len()};
    const auto header = range_int{conn.req_header_end};
    Http1BufferExtent initial;
    if (!conn.recv_buf.data() || start > end.value() || end > total.value() ||
        header > total.value() || (header != 0 && end > header.value()) ||
        !initial.try_set(conn.req_initial_send_len) || initial > total.value())
        return false;

    const auto delta = inserted - (end - start);
    Http1BufferExtent next_total, next_header, destination;
    if (!next_total.try_set((total + delta).value()) || next_total > conn.recv_buf.capacity() ||
        !destination.try_set_at_most(start + inserted, next_total) ||
        (header != 0 && !next_header.try_set((header + delta).value())))
        return false;
    if (initial > start.value() && !initial.try_set((initial + delta).value())) return false;
    range_int<0, UINT32_MAX> source_start;
    if (destination != end.value() &&
        source_start.try_set_at_most(end, total - range_constant<1>())) {
        const auto tail = (total - source_start).max(range_constant<0>());
        const auto target_start = destination.min(range_constant<UINT32_MAX - 1>());
        __builtin_memmove(conn.recv_buf.mutable_data() + target_start.index(),
                          conn.recv_buf.mutable_data() + source_start.index(),
                          tail.to_u64());
    }
    conn.recv_buf.set_len(next_total.value());
    conn.req_header_end = next_header.to<decltype(conn.req_header_end)>();
    conn.req_initial_send_len = initial.value();
    return true;
}

// Advance one line at a time. A partial final line cannot borrow its LF
// from the body or a coalesced frame.
struct RequestField {
    Http1BufferExtent start, end;

    [[nodiscard]] bool find(const u8* data,
                            Http1BufferExtent from,
                            Http1BufferExtent limit,
                            Str name) {
        constexpr auto one = range_constant<1>();
        Http1BufferExtent name_length;
        if (!name_length.try_set(name.len.value())) return false;
        end = from;
        while ((end + name_length) < limit.value()) {
            start = end;
            range_int<0, UINT32_MAX> slot;
            if (!slot.try_set(start.value())) return false;
            const auto* line = data + slot.index();
            const auto remaining = (limit - start).max(range_constant<0>());
            const auto* lf =
                reinterpret_cast<const u8*>(__builtin_memchr(line, '\n', remaining.to_u64()));
            if (!lf || !end.try_set(lf - data)) return false;
            end = (end + one).min(limit);
            range_int<0, UINT32_MAX> colon;
            if (colon.try_set_at_most(start + name_length, end - one) &&
                data[colon.index()] == ':' &&
                http_header_name_eq_ci(reinterpret_cast<const char*>(line),
                                       name.len.value(),
                                       name.ptr,
                                       name.len.value()))
                return true;
        }
        return false;
    }
};
}  // namespace detail

// The method and version stay in place relative to the rewritten target.
inline bool rewrite_request_line_path(Connection& conn) {
    if (!conn.req_path_overridden) return true;
    const Str path = conn.req_path_override;
    if (!conn.recv_buf.data() || !detail::request_edit_source_stable(conn, path) ||
        !forward_target_valid(path))
        return false;
    const auto total = range_int{conn.recv_buf.len()};
    auto* buf = conn.recv_buf.mutable_data();
    Http1BufferExtent pos;
    constexpr auto one = range_constant<1>();
    auto find_space = [&]() {
        range_int<1, UINT32_MAX + 1LL> next;
        while (next.try_set_at_most(pos + one, total)) {
            const auto c = buf[(next - one).index()];
            if (c == ' ') return true;
            if (c == '\r' || c == '\n') return false;
            pos = next;
        }
        return false;
    };
    if (!find_space()) return false;
    pos = (pos + one).min(total);
    const auto start = pos;
    range_int<1, kMaxForwardTargetBytes + 1> length;
    if (!find_space() || !length.try_set(path.len.value()) ||
        !detail::splice_request_span(conn, start, pos, length))
        return false;
    conn.clear_raw_request_target_witness();
    const auto target = start.min(range_constant<UINT32_MAX - 1>());
    __builtin_memcpy(buf + target.index(), path.ptr, length.to_u64());
    return true;
}

// Apply forward(set_header:) overrides to the buffered request before forwarding.
// For each (name, value): replace the FIRST existing header line (case-insensitive)
// in place — or insert "Name: Value\r\n" before the blank-line terminator — then
// delete every further field with the same name, so a client that sent the header
// more than once can't smuggle its own value past the override. The header line is
// written directly into recv_buf (no fixed scratch limit), and recv_buf's length,
// req_header_end, and req_initial_send_len are adjusted by each edit's delta — the
// same in-place mechanics as rewrite_request_line_path. Returns false if any
// override can't fit recv_buf (so the caller fails the request closed rather than
// forwarding it with a security-sensitive override silently dropped); true on a
// no-op or full success.
[[nodiscard]] inline bool request_header_override_line_length(i64 name_len,
                                                              i64 value_len,
                                                              i64* out) {
    range_int<0, __int128_t{UINT32_MAX} + 1> name, value, length;
    if (!out || !name.try_set(name_len) || !value.try_set(value_len) ||
        !length.try_set((name + value + range_constant<4>()).value()))
        return false;
    *out = length.value();
    return true;
}

inline bool apply_request_header_overrides(Connection& conn) {
    if (conn.req_body_override_failed) return false;
    if (conn.req_header_override_count == 0 && !conn.req_header_override_overflow) return true;
    if (conn.req_header_override_overflow ||
        conn.req_header_override_count > Connection::kMaxReqHeaderOverrides)
        return false;
    u8* buf = conn.recv_buf.mutable_data();
    const auto header = range_int{conn.req_header_end};
    if (!buf || header < 4 || header > conn.recv_buf.len()) return false;
    constexpr auto one = range_constant<1>();
    constexpr auto two = range_constant<2>();
    auto first = detail::find_header_byte(buf, Http1BufferExtent{}, header, '\n');
    if (!first.try_set_at_most(first + one, header - two)) return false;

    static_assert(Connection::kMaxReqHeaderOverrides == 16);
    const auto count = range_int{conn.req_header_override_count};
    for (range_int<0, Connection::kMaxReqHeaderOverrides> slot; slot < count.value();) {
        const auto& field = slot.at(conn.req_header_overrides);
        const Str name = field.name;
        const Str val = field.value;
        const auto mask = 1u << slot.to_u64();
        const bool append = (conn.req_header_append_mask & mask) != 0;
        const bool remove = (conn.req_header_remove_mask & mask) != 0;
        if (remove && (append || val.len.value() != 0)) return false;
        // Validate at the choke point before any byte reaches the wire. The DSL
        // parser already validates literals at compile time, but overrides recorded
        // directly through RIR are otherwise unchecked — an empty/non-tchar name, a
        // value carrying CR/LF or other control bytes (header injection), or a
        // reserved framing name (Content-Length/Transfer-Encoding/Connection) must
        // fail the request closed, never be forwarded.
        // The admitted line has a positive name plus four fixed separator bytes.
        range_int<1, UINT32_MAX - 3> name_len;
        range_int<0, UINT32_MAX - 4> value_len;
        Http1BufferExtent line_len;
        i64 size = 0;
        if (!request_header_override_line_length(name.len.value(), val.len.value(), &size) ||
            !line_len.try_set(size) || !name_len.try_set(name.len.value()) ||
            !value_len.try_set(val.len.value()) || !name.ptr ||
            !detail::request_edit_source_stable(conn, name) ||
            !detail::request_edit_source_stable(conn, val) ||
            validate_response_header(name.ptr, name.len, val.ptr, val.len) !=
                HttpHeaderValidation::Ok)
            return false;

        auto limit = [&]() {
            return (range_int{conn.req_header_end} - two).max(range_constant<0>());
        };
        auto search = first;
        detail::RequestField match;
        if (!remove) {
            if (append || !match.find(buf, first, limit(), name)) match.start = match.end = limit();
            if (!search.try_set((match.start + line_len).value()) ||
                !detail::splice_request_span(conn, match.start, match.end, line_len))
                return false;
            const auto name_slot = match.start.min(range_constant<UINT32_MAX - 1>());
            auto* const name_start = buf + name_slot.index();
            auto* const separator = name_start + name_len.index();
            __builtin_memcpy(name_start, name.ptr, name_len.to_u64());
            __builtin_memcpy(separator, ": ", 2);
            if (value_len != 0)
                __builtin_memcpy(separator + two.index(), val.ptr, value_len.to_u64());
            __builtin_memcpy(separator + (two + value_len).index(), "\r\n", 2);
        }
        while (!append && match.find(buf, search, limit(), name)) {
            if (!detail::splice_request_span(conn, match.start, match.end, {})) return false;
            search = match.start;
        }
        if (!slot.try_set((slot + one).value())) break;
    }
    return true;
}

#if RUT_ENABLE_WEBSOCKET
// Remove the `Sec-WebSocket-Extensions` request header (in place) before forwarding a
// terminate-route upgrade, so client and backend can't negotiate a per-message extension
// (permessage-deflate) the inspection engine can't read — its frames would carry RSV1 and
// be failed. Same in-place mechanics as rewrite_request_line_path: the header sits in the
// buffered request, so trailing bytes shift up and the forward length / header_end shrink.
inline void strip_ws_extensions(Connection& conn) {
    u8* buf = conn.recv_buf.mutable_data();
    if (buf == nullptr) return;
    constexpr auto name = lit_str("sec-websocket-extensions");
    Http1BufferExtent search;
    detail::RequestField match;
    for (;;) {
        const auto total = range_int{conn.recv_buf.len()};
        const auto limit = conn.req_header_end ? range_int{conn.req_header_end}.min(total) : total;
        if (!match.find(buf, search, limit, name) ||
            !detail::splice_request_span(conn, match.start, match.end, {}))
            return;
        search = match.start;
    }
}
#endif

// Materialize the foundation target-transform effect for the first supported
// domain.  This deliberately runs before target selection, policy materializa-
// tion, slot acquisition, idle reuse, and socket/connect side effects.  Every
// validation and size check happens before the first recv_buf mutation.
// Explicit general prefix modes share the ordinary request-line rewriter.
// The legacy clean-prefix profile below retains its existing admission contract.
[[nodiscard]] inline bool materialize_general_target_transform(
    Connection& conn, const ForwardTargetTransformSpec& spec) {
    if (!forward_target_transform_spec_valid(spec) || conn.req_path_overridden ||
        conn.req_body_overridden || conn.req_malformed || conn.req_header_override_overflow ||
        conn.resp_header_mutation_pending_count != conn.resp_header_mutation_count ||
        conn.resp_header_mutation_pending_overflow || conn.resp_header_mutation_overflow)
        return false;
    HttpParser parser;
    ParsedRequest request;
    parser.reset();
    if (parser.parse(conn.recv_buf.data(), conn.recv_buf.len(), &request) !=
            ParseStatus::Complete ||
        parser.header_end != conn.req_header_end ||
        conn.req_initial_send_len < range_int{parser.header_end}.value() ||
        conn.req_initial_send_len > range_int{conn.recv_buf.len()}.value() ||
        !forward_target_valid(request.path))
        return false;
    auto& arena = conn.json_arena;
    auto allocate = [&] [[nodiscard]] (i64 bytes) -> char* {
        range_int<0, 262145> requested;
        if (!requested.try_set(bytes)) return nullptr;
        const auto remaining = range_constant<262144>() - requested;
        if (arena.backend.pool == nullptr || (!arena.current && !arena.init(arena.backend.pool)) ||
            arena.space_used() > remaining.to_u64())
            return nullptr;
        return static_cast<char*>(arena.alloc(bytes));
    };
    Str target = request.path;
    range_int<1, kMaxForwardTargetBytes + 1> request_path_len;
    range_int<1, __int128_t{kMaxForwardTargetTransformPrefixLen} + 1> strip_prefix_len,
        replace_prefix_len;
    if (!request_path_len.try_set(request.path.len.value()) ||
        !strip_prefix_len.try_set(spec.strip_prefix.len.value()) ||
        !replace_prefix_len.try_set(spec.replace_prefix.len.value()))
        return false;
    if (spec.mode == ForwardTargetTransformMode::NormalizedPrefix) {
        char* normalized = allocate(request_path_len.value());
        i64 length = 0;
        if (!normalized ||
            !normalize_forward_target(target, normalized, request_path_len.value(), &length))
            return false;
        target = {normalized, length};
    }
    range_int<1, kMaxForwardTargetBytes + 1> target_len;
    if (!target_len.try_set(target.len.value())) return false;
    range_int<0, kMaxForwardTargetBytes + 1> path_length;
    while (path_length.value() < target_len.value() && target.ptr[path_length.index()] != '?') {
        if (!path_length.try_set((path_length + range_constant<1>()).value())) return false;
    }
    if (strip_prefix_len.value() > path_length.value() ||
        __builtin_memcmp(target.ptr, spec.strip_prefix.ptr, strip_prefix_len.to_u64()) != 0)
        return false;
    range_int<0, kMaxForwardTargetBytes + 1> tail;
    if (!tail.try_set((target_len - strip_prefix_len).value())) return false;
    range_int<0, kMaxForwardTargetBytes + 1> size;
    if (!size.try_set((replace_prefix_len + tail).value())) return false;
    char* rewritten = allocate(size.value());
    if (rewritten == nullptr) return false;
    __builtin_memcpy(rewritten, spec.replace_prefix.ptr, replace_prefix_len.to_u64());
    __builtin_memcpy(rewritten + replace_prefix_len.index(),
                     target.ptr + strip_prefix_len.index(),
                     tail.to_u64());
    i64 final_length = size.value();
    if (spec.mode == ForwardTargetTransformMode::NormalizedPrefix &&
        !normalize_forward_target(
            {rewritten, size.value()}, rewritten, size.value(), &final_length))
        return false;
    if (!forward_target_valid({rewritten, final_length})) return false;
    range_int<1, kMaxForwardTargetBytes + 1> final_length_bounded;
    if (!final_length_bounded.try_set(final_length)) return false;
    const auto kFinalBytes =
        range_int{conn.recv_buf.len()} + final_length_bounded - request_path_len;
    if (kFinalBytes < 0 || kFinalBytes > conn.recv_buf.capacity()) return false;
    // H2 has already stabilized response values before constructing its synth;
    // its send_buf contains protocol frames and must not be used as H1 scratch.
    if (conn.protocol != ConnProtocol::Http2 &&
        !conn.snapshot_response_mutations_before_request_rewrite())
        return false;
    conn.req_path_override = {rewritten, final_length};
    conn.req_path_overridden = true;
    const bool kRewritten = rewrite_request_line_path(conn);
    conn.req_path_override = {};
    conn.req_path_overridden = false;
    if (!kRewritten) return false;
    if (conn.response_mutations_snapshotted) conn.retry_req_snapshot_replayable = false;
    conn.target_transform_recorded = false;
    conn.target_transform_id = 0;
    return true;
}

[[nodiscard]] inline bool materialize_request_target_transform(Connection& conn,
                                                               const RouteConfig& config) {
    if (!conn.target_transform_recorded) return true;
    if (config.target_transform_id_is_valid(conn.target_transform_id) &&
        config.target_transforms[(range_int{conn.target_transform_id} - range_constant<1>())
                                     .max(range_constant<0>())
                                     .index()]
                .mode != ForwardTargetTransformMode::CleanPrefix)
        return materialize_general_target_transform(
            conn,
            config.target_transforms[(range_int{conn.target_transform_id} - range_constant<1>())
                                         .max(range_constant<0>())
                                         .index()]);
    if (!config.target_transform_id_is_valid(conn.target_transform_id) ||
        conn.protocol == ConnProtocol::Http2 || conn.tls_active || conn.req_path_overridden ||
        conn.req_http_version != std::to_underlying(HttpVersion::Http11) ||
        conn.req_method == std::to_underlying(LogHttpMethod::Head) ||
        conn.req_body_mode != BodyMode::None || conn.req_body_remaining != 0 ||
        conn.request_body_fully_buffered || conn.req_malformed || conn.req_wants_upgrade ||
        conn.req_header_override_count != 0 || conn.req_header_override_overflow ||
        conn.resp_header_mutation_count != 0 || conn.resp_header_mutation_pending_count != 0 ||
        conn.resp_header_mutation_pending_overflow || conn.resp_header_mutation_overflow)
        return false;

    u8* data = conn.recv_slice.data();
    const auto total = range_int{conn.recv_buf.len()};
    if (data == nullptr || conn.recv_buf.data() != data || total.value() == 0) return false;

    HttpParser parser;
    ParsedRequest req;
    parser.reset();
    if (parser.parse(data, total.value(), &req) != ParseStatus::Complete ||
        req.version == HttpVersion::Unknown || req.has_content_length || req.chunked ||
        req.upgrade || req.has_upgrade_header || parser.header_end != conn.req_header_end ||
        conn.req_initial_send_len != range_int{parser.header_end}.value())
        return false;
    auto header_name_eq = [](const Str& name, const char* literal, i64 literal_len) {
        if (name.len.value() != literal_len) return false;
        for (i64 i = 0; i < name.len.value(); i++) {
            u8 a = byte_value(name.ptr[i]);
            u8 b = byte_value(literal[i]);
            a = ascii_lower(a);
            b = ascii_lower(b);
            if (a != b) return false;
        }
        return true;
    };
    for (u32 i = 0; i < req.header_count; i++) {
        const Str name = req.headers[i].name;
        if (header_name_eq(name, "transfer-encoding", 17) || header_name_eq(name, "te", 2) ||
            header_name_eq(name, "expect", 6))
            return false;
    }
    if (req.version != HttpVersion::Http11) return false;

    range_int<0, __int128_t{UINT32_MAX} + 1> target_len;
    if (!target_len.try_set(req.path.len.value())) return false;
    i64 target_start_value = 0;
    if (!byte_span_offset_within(
            data, total.value(), req.path.ptr, target_len.value(), &target_start_value))
        return false;
    range_int<0, UINT32_MAX> target_start;
    if (target_len == 0 || !target_start.try_set(target_start_value) ||
        data[target_start.index()] != '/')
        return false;
    const u8* path = data + target_start.index();

    Http1BufferExtent position;
    range_int<1, UINT32_MAX + 1LL> next;
    constexpr auto one = range_constant<1>();
    i64 path_length = target_len.value();
    bool found_query = false;
    while (next.try_set_at_most(position + one, target_len)) {
        const auto slot = next - one;
        const u8 c = path[slot.index()];
        if (c == '#') return false;
        if (!found_query && c == '?') {
            path_length = slot.value();
            found_query = true;
        }
        position = next;
    }
    if (path_length == 0) return false;
    range_int<0, __int128_t{UINT32_MAX} + 1> path_len;
    if (!path_len.try_set(path_length)) return false;

    position = {};
    while (next.try_set_at_most(position + one, path_len)) {
        const auto slot = next - one;
        const u8 c = path[slot.index()];
        if (c < 0x21 || c == 0x7f || c == '%' || c == '#') return false;
        if (slot > 0 && c == '/' && path[(slot - one).max(range_constant<0>()).index()] == '/')
            return false;
        position = next;
    }
    range_int<1, __int128_t{UINT32_MAX} + 2> segment_start = range_constant<1>();
    range_int<1, __int128_t{UINT32_MAX} + 2> segment_position = range_constant<1>();
    while (segment_position.value() <= path_len.value()) {
        if (segment_position.value() == path_len.value() || path[segment_position.index()] == '/') {
            const i64 segment_len = (segment_position - segment_start).value();
            if ((segment_len == 1 && path[segment_start.index()] == '.') ||
                (segment_len == 2 && path[segment_start.index()] == '.' &&
                 path[(segment_start + range_constant<1>()).index()] == '.'))
                return false;
            if (!segment_start.try_set((segment_position + range_constant<1>()).value()))
                return false;
        }
        if (!segment_position.try_set((segment_position + range_constant<1>()).value()))
            return false;
    }

    range_int<1, __int128_t{kMaxForwardTargetTransforms} + 1> transform_id;
    if (!transform_id.try_set(conn.target_transform_id)) return false;
    const auto& spec = config.target_transforms[(transform_id - range_constant<1>()).index()];
    range_int<0, __int128_t{UINT32_MAX} + 1> strip_prefix_len, replace_prefix_len;
    if (!strip_prefix_len.try_set(spec.strip_prefix.len.value()) ||
        !replace_prefix_len.try_set(spec.replace_prefix.len.value()) ||
        !forward_target_transform_spec_valid(spec) || path_len.value() < strip_prefix_len.value() ||
        __builtin_memcmp(path, spec.strip_prefix.ptr, strip_prefix_len.to_u64()) != 0)
        return false;

    range_int<0, __int128_t{UINT32_MAX} + 1> suffix_len, query_len;
    if (!suffix_len.try_set((path_len - strip_prefix_len).value()) ||
        !query_len.try_set((target_len - path_len).value()))
        return false;
    const auto new_target_len = replace_prefix_len + suffix_len + query_len;
    const auto length_delta = new_target_len - target_len;
    const i64 delta = length_delta.value();
    const auto final_total = total + length_delta;
    if (new_target_len.value() > range_constant<UINT32_MAX>().value() || final_total.value() < 0 ||
        final_total.value() > conn.recv_buf.capacity())
        return false;

    const auto target_end = target_start + target_len;
    range_int<0, __int128_t{UINT32_MAX} + 1> new_target_end, initial_send_len, buffer_len,
        header_end;
    range_int<0, __int128_t{UINT32_MAX} + 1> bounded_initial;
    if (!bounded_initial.try_set(conn.req_initial_send_len) ||
        !new_target_end.try_set((target_start + new_target_len).value()) ||
        !header_end.try_set((range_int{conn.req_header_end} + length_delta).value()) ||
        !initial_send_len.try_set((bounded_initial + length_delta).value()) ||
        !buffer_len.try_set(final_total.value()))
        return false;
    const auto suffix_start = target_start + strip_prefix_len;
    const auto suffix_dest = target_start + replace_prefix_len;
    range_int<0, __int128_t{UINT32_MAX} + 1> suffix_copy_len, trailing_len;
    if (!suffix_copy_len.try_set((suffix_len + query_len).value()) ||
        !trailing_len.try_set((total - target_end).value()))
        return false;
    conn.clear_raw_request_target_witness();
    if (delta < 0) {
        __builtin_memmove(
            data + suffix_dest.index(), data + suffix_start.index(), suffix_copy_len.to_u64());
        __builtin_memmove(
            data + new_target_end.index(), data + target_end.index(), trailing_len.to_u64());
    } else {
        __builtin_memmove(
            data + new_target_end.index(), data + target_end.index(), trailing_len.to_u64());
        __builtin_memmove(
            data + suffix_dest.index(), data + suffix_start.index(), suffix_copy_len.to_u64());
    }
    __builtin_memcpy(
        data + target_start.index(), spec.replace_prefix.ptr, replace_prefix_len.to_u64());
    conn.recv_buf.set_len(buffer_len.value());
    conn.req_header_end = header_end.to<decltype(conn.req_header_end)>();
    conn.req_initial_send_len = initial_send_len.value();
    if (conn.response_mutations_snapshotted) conn.retry_req_snapshot_replayable = false;
    conn.target_transform_recorded = false;
    conn.target_transform_id = 0;
    return true;
}

inline bool request_policy_name_eq(const u8* p, u32 n, const char* q, u32 qn) {
    if (n != qn) return false;
    const i64 len = range_int{n}.value();
    for (i64 i = 0; i < len; i++) {
        u8 a = p[i];
        u8 b = byte_value(q[i]);
        a = ascii_lower(a);
        b = ascii_lower(b);
        if (a != b) return false;
    }
    return true;
}

// ID4 (`host: .preserve`) fails the whole request closed for a `Connection`
// nomination of any of these names, rather than dropping the nominated
// header like every other nomination: `content-length` also drives how many
// body bytes the serializer copies onto the wire (dropping the header while
// still forwarding the already-validated body would desync a persistent
// upstream connection -- request smuggling); `host` is written
// unconditionally before nominations are even consulted, and an upstream
// request with no Host at all is invalid HTTP/1.1; the three forwarded-
// provenance headers could let a client mask the request's real origin if
// silently dropped; and a pseudo-header-shaped token (first byte `:`, e.g.
// the aliased `:authority`) is bytes-only in an H1 `Connection` value but
// still fails the same way, matching Envoy's own `sanitizeConnectionHeader`
// (`source/common/http/utility.cc`) rejection of the identical shape. Every
// other nomination -- including `te`, `close`, `keep-alive`, `upgrade`
// (when not paired with a semantically present `Upgrade` value, which is a
// separate genuine-upgrade check the two call sites below make themselves),
// and an arbitrary name such as `x-foo` -- is safe to admit here: it is
// either handled specially elsewhere (`te`) or simply dropped along with
// its nominated field, matching Envoy's own sanitization. Shared by the
// ordinary ID4 serializer's nomination loop and the paired-HEAD
// `suppress_body` preflight's Connection-value token scan so the two paths
// cannot silently drift apart (Codex round-17 review, PR #696).
inline bool request_policy_connection_nomination_is_protected(const u8* p, u32 n) {
    return (n != 0 && p[0] == ':') || request_policy_name_eq(p, n, "content-length", 14) ||
           request_policy_name_eq(p, n, "host", 4) ||
           request_policy_name_eq(p, n, "x-forwarded-for", 15) ||
           request_policy_name_eq(p, n, "x-forwarded-host", 16) ||
           request_policy_name_eq(p, n, "x-forwarded-proto", 17);
}

// Trim OWS (space/HTAB) from both ends of [start, end), matching the OWS
// trimming already applied to header values throughout this file.
inline void request_policy_trim_ows(const u8*& start, const u8*& end) {
    while (start < end && (*start == ' ' || *start == '\t')) start++;
    while (end > start && (end[-1] == ' ' || end[-1] == '\t')) end--;
}

// Scan a comma-separated header value (already OWS-trimmed at the field
// level) for a token that, once trimmed of its own OWS, case-insensitively
// equals `token`. Shared by the TE "trailers" token search (Envoy's
// `sanitizeConnectionHeader`, source/common/http/utility.cc, splits TE on
// commas via `StringUtil::splitToken` and keeps the header, rewritten to
// exactly "trailers", only when one token case-insensitively equals
// "trailers" -- not only when the whole field value does) and the Connection
// "upgrade" token search below (RFC 7230 comma-separated Connection tokens;
// Envoy's `Utility::isUpgrade` uses the same per-token search and does not
// care whether a "close" token is also present).
inline bool request_policy_comma_value_has_token(const u8* value_start,
                                                 const u8* value_end,
                                                 const char* token,
                                                 u32 token_len) {
    const u8* tok = value_start;
    while (tok <= value_end) {
        const u8* tok_end = tok;
        while (tok_end < value_end && *tok_end != ',') tok_end++;
        const u8* t0 = tok;
        const u8* t1 = tok_end;
        request_policy_trim_ows(t0, t1);
        range_int<0, __int128_t{UINT32_MAX} + 1> tok_len;
        if (t1 > t0 && tok_len.try_set(t1 - t0) &&
            request_policy_name_eq(t0, tok_len.to<decltype(token_len)>(), token, token_len))
            return true;
        if (tok_end >= value_end) break;
        tok = tok_end + 1;
    }
    return false;
}

// Envoy's `HeaderUtility::authorityIsValid` character class
// (source/common/http/header_utility.cc): permits alnum plus the RFC 3986
// sub-delims (`!$%&'()*+,;=`), `-._~`, and `:@[]` (colon/at/brackets for
// port, user-info, and IPv6 literals); rejects `/`, all other punctuation,
// controls, space, and any byte >= 0x80. ID4 preserves the client's Host
// verbatim instead of writing the upstream endpoint, so it is the one
// profile that must validate the value's syntax itself before forwarding it
// as the upstream request-line/Host authority (Envoy rejects a malformed
// authority before routing; different origins may otherwise interpret
// invalid authorities inconsistently).
inline bool request_policy_host_authority_byte_is_valid(u8 c) {
    if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) return true;
    switch (c) {
        case '!':
        case '$':
        case '%':
        case '&':
        case '\'':
        case '(':
        case ')':
        case '*':
        case '+':
        case ',':
        case '-':
        case '.':
        case ':':
        case ';':
        case '=':
        case '@':
        case '[':
        case ']':
        case '_':
        case '~':
            return true;
        default:
            return false;
    }
}

[[nodiscard]] inline bool request_policy_host_authority_is_valid(const u8* p, i64 n) {
    if (n < 0 || (n != 0 && !p)) return false;
    for (i64 i = 0; i < n; i++) {
        if (!request_policy_host_authority_byte_is_valid(p[i])) return false;
    }
    return true;
}

// ID4 (Http11PreserveHostLowercase) targets the plain milestone bootstrap
// HTTP connection manager: no `use_remote_address: true`, no configured
// `internal_address_config`, no `forward_client_cert_details`
// (docs/envoy-converter.md). Under that fixed shape Envoy's own
// `ConnectionManagerUtility::mutateRequestHeaders`
// (source/common/http/conn_manager_utility.cc, v1.39.1 line numbers below)
// sanitizes sixteen of the seventeen client-supplied headers listed here on
// every request, before route selection, regardless of what the client
// supplied; the seventeenth, `x-envoy-external-address`, is not one of
// `mutateRequestHeaders`'s own removals and is a Rut-side hardening addition
// -- see its bullet below for why:
//
// * `x-envoy-internal`: `request_headers.removeEnvoyInternalRequest()`
//   (line 142, under "Clean proxy headers") runs unconditionally, and the
//   header is written back (`setReferenceEnvoyInternalRequest`, lines
//   278-280) only when `internal_request` is true -- which needs
//   `allow_trusted_address_checks` (line 263), itself only ever set inside
//   `if (config.useRemoteAddress())` (lines 163-164). Without
//   `use_remote_address` a request is external no matter what it carries,
//   so the removal always stands and a client can never present itself as
//   internal to the upstream (Codex round-7 review, PR #696).
// * the fourteen `x-envoy-*` headers `cleanInternalHeaders` (lines
//   351-388) removes regardless of `edge_request`: `internal_request` is
//   always false, so line 282 always reaches it, and `edge_request =
//   !internal_request && config.useRemoteAddress()` (line 275) is always
//   false too (`useRemoteAddress()` defaults false). They let Envoy's own
//   router/retry/hedging/tracing logic accept trusted operator or
//   front-Envoy instructions, and an untrusted external client must not be
//   able to inject them onto the upstream request. `cleanInternalHeaders`'s
//   five `edge_request`-gated removals (`x-envoy-decorator-operation`,
//   `x-envoy-downstream-service-cluster`, `x-envoy-downstream-service-node`,
//   `x-envoy-original-path`, `x-envoy-original-host`) are unreachable under
//   this fixed `edge_request == false` shape and pass through unchanged
//   like any other client header, same as any name not in this list.
// * `x-forwarded-client-cert`: `mutateXfccRequestHeader` (called at line
//   324; body at lines 662-686) applies the HCM's static
//   `forward_client_cert_details`, whose proto default is `SANITIZE` ("Do
//   not send the XFCC header to the next hop. This is the default value.",
//   api/envoy/extensions/filters/network/http_connection_manager/v3/
//   http_connection_manager.proto), and `applyForwardClientCertConfig`
//   (lines 541-545) then calls `removeForwardedClientCert()` -- for
//   `Sanitize` outright, and independently for any connection that is not
//   mutual TLS, so it fires on this cleartext listener either way. An
//   upstream that trusts XFCC must never receive a certificate identity the
//   client asserted itself (Codex round-7 review, PR #696).
// * `x-envoy-external-address`: unlike the sixteen names above,
//   `mutateRequestHeaders` never removes a client-supplied value for this
//   one -- `request_headers.setEnvoyExternalAddress(...)` (line 308) only
//   ever *writes* it, gated by `edge_request`, which (as above) requires
//   `config.useRemoteAddress() == true` and is therefore unreachable under
//   this milestone's fixed HCM shape; `cleanInternalHeaders`'s fourteen
//   unconditional removals (lines 368-381) do not name it either, and the
//   route's `internal_only_headers` list it also consults (line 282) is
//   empty by default and unset by this converter. A client-supplied
//   `x-envoy-external-address` would therefore reach the upstream verbatim
//   through a real Envoy configured this exact way too -- this is not a
//   byte-accurate mirror of an Envoy removal call. Rut strips it anyway as
//   its own hardening: this header exists specifically so a trusted hop can
//   assert the address it accepted a connection from, and letting a client
//   forge that assertion for itself defeats the header's purpose regardless
//   of whether the milestone's particular Envoy shape happens to also let it
//   through (Codex round-8 review, PR #696; recorded as a documented
//   per-request divergence in docs/envoy-compatibility.md, not a
//   RutCapabilities gate).
inline bool request_policy_is_stripped_client_envoy_header(const u8* p, u32 n) {
    return request_policy_name_eq(p, n, "x-envoy-internal", 16) ||
           request_policy_name_eq(p, n, "x-envoy-retriable-status-codes", 30) ||
           request_policy_name_eq(p, n, "x-envoy-retriable-header-names", 30) ||
           request_policy_name_eq(p, n, "x-envoy-retry-on", 16) ||
           request_policy_name_eq(p, n, "x-envoy-retry-grpc-on", 21) ||
           request_policy_name_eq(p, n, "x-envoy-max-retries", 19) ||
           request_policy_name_eq(p, n, "x-envoy-upstream-alt-stat-name", 30) ||
           request_policy_name_eq(p, n, "x-envoy-upstream-rq-timeout-ms", 30) ||
           request_policy_name_eq(p, n, "x-envoy-upstream-rq-per-try-timeout-ms", 38) ||
           request_policy_name_eq(p, n, "x-envoy-upstream-rq-timeout-alt-response", 40) ||
           request_policy_name_eq(p, n, "x-envoy-expected-rq-timeout-ms", 30) ||
           request_policy_name_eq(p, n, "x-envoy-force-trace", 19) ||
           request_policy_name_eq(p, n, "x-envoy-ip-tags", 15) ||
           request_policy_name_eq(p, n, "x-envoy-original-url", 20) ||
           request_policy_name_eq(p, n, "x-envoy-hedge-on-per-try-timeout", 32) ||
           request_policy_name_eq(p, n, "x-forwarded-client-cert", 23) ||
           request_policy_name_eq(p, n, "x-envoy-external-address", 24);
}

// Envoy's `HeaderMapImpl` gives every one of these request headers a single
// O(1) inline storage slot (`envoy/http/header_map.h`, v1.39.1:
// `INLINE_REQ_HEADERS` (line 221: `INLINE_REQ_STRING_HEADERS`, line 180, +
// `INLINE_REQ_NUMERIC_HEADERS`, line 213) and `INLINE_REQ_RESP_HEADERS`
// (line 265: `INLINE_REQ_RESP_STRING_HEADERS`, line 249 -- `Connection`,
// `ContentType`, `EnvoyDecoratorOperation`, `KeepAlive`, `ProxyConnection`,
// `ProxyStatus`, `RequestId`, `TransferEncoding`, `Upgrade`, `Via` -- +
// `INLINE_REQ_RESP_NUMERIC_HEADERS`, line 261 -- `ContentLength`,
// `EnvoyAttemptCount`; every one of these twelve names is covered below,
// either in the table or in one of the exclusion lists in this comment),
// plus every request-side `Http::RegisterCustomInlineHeader<
// CustomInlineHeaderRegistry::Type::RequestHeaders>` registration -- found
// via `gh search code "RegisterCustomInlineHeader" --repo envoyproxy/envoy`,
// e.g. source/extensions/filters/http/{cdn_loop,cors,cache,csrf,decompressor,
// jwt_authn,grpc_web,oauth2,compressor,grpc_http1_reverse_bridge}/*.cc(.h),
// source/extensions/filters/common/expr/context.cc,
// source/extensions/tracers/skywalking/trace_segment_reporter.cc,
// source/extensions/access_loggers/open_telemetry/access_log_impl.cc, and
// contrib/sxg/filters/http/source/filter.cc; wire strings resolved from
// `source/common/http/headers.h`'s `HeaderValues`/`CustomHeaderValues`).
// `appendCopy`/`HeaderMapImpl::insertByKey` coalesce a second physical field
// into that one slot (comma-joined) rather than keeping a second line.
// `server`, `grpc-status`, `grpc-message`, and `x-envoy-upstream-service-
// time` are deliberately NOT in this table (Codex round-13 review raised
// them, but they are response/trailer-only, not shared): `Server` is in
// `INLINE_RESP_STRING_HEADERS` (line 228), `EnvoyUpstreamServiceTime` is in
// `INLINE_RESP_NUMERIC_HEADERS` (line 238), and `GrpcMessage`/`GrpcStatus`
// are in `INLINE_RESP_STRING_HEADERS_TRAILERS`/`INLINE_RESP_NUMERIC_HEADERS_
// TRAILERS` (lines 272/274) -- none of which `RequestHeaderMap` (line 738:
// `RequestOrResponseHeaderMap` + `INLINE_REQ_STRING_HEADERS`/
// `INLINE_REQ_NUMERIC_HEADERS` only) inherits; only `ResponseHeaderMap`
// (line 771) and `ResponseTrailerMap` (line 786) do. A client sending two
// of these as *request* headers therefore gets two ordinary (non-inline)
// physical lines from a real Envoy `RequestHeaderMapImpl` too, so this
// profile forwarding both unchanged already matches Envoy byte for byte;
// adding them here would instead manufacture a new, incorrect 400 for a
// shape Envoy forwards.
// `:method`/`:path`/`:protocol`/`:scheme`/`:authority` are H2 pseudo-headers
// with no HTTP/1.1 wire form and are omitted. `host`, `content-length`,
// `te`, `connection`, `expect`, `upgrade`, and `x-forwarded-proto` are also
// omitted: each already has its own fail-closed or canonicalizing duplicate
// handling above (host/xfp count checks, the TE/Connection nomination
// rules), so folding them into this generic table would just duplicate or
// conflict with that logic. `keep-alive` and `proxy-connection` are omitted
// too: `drop_fixed` above (via `request_policy_is_stripped_client_envoy_
// header` and its own literal checks) already strips every physical
// occurrence of those unconditionally, so no duplicate can ever reach
// upstream regardless of this table. `transfer-encoding` is omitted for a
// different reason -- not because it is stripped, but because
// `inspect_request_policy_body` fails the whole request closed outright on
// the first physical occurrence of it, before this serializer ever runs
// (Codex sweep-11/sweep-13 review, PR #696: an earlier revision of this
// comment grouped it with the two unconditionally-stripped names above,
// which is not what happens to it), so a duplicate can never reach this
// table's own duplicate-detection logic either. This profile does not
// replicate Envoy's coalescing for the remaining names, so
// a second physical occurrence of any of them fails the request closed
// (400) instead of silently forwarding upstream bytes that diverge from
// what an Envoy-parity client intended.
struct RequestPolicyInlineHeaderEntry {
    const char* name;
    u32 len;
};
inline constexpr RequestPolicyInlineHeaderEntry kInlineRequestHeaders[] = {
    {"x-client-trace-id", 17},
    {"x-envoy-downstream-service-cluster", 34},
    {"x-envoy-downstream-service-node", 31},
    {"x-envoy-is-timeout-retry", 24},
    {"x-envoy-original-path", 21},
    {"x-envoy-original-host", 21},
    {"x-forwarded-for", 15},
    {"x-forwarded-host", 16},
    {"grpc-timeout", 12},
    {"user-agent", 10},
    {"x-envoy-upstream-stream-duration-ms", 35},
    {"x-forwarded-port", 16},
    {"x-envoy-attempt-count", 21},
    {"content-type", 12},
    {"x-envoy-decorator-operation", 27},
    {"proxy-status", 12},
    {"x-request-id", 12},
    {"via", 3},
    {"cdn-loop", 8},
    {"access-control-request-headers", 30},
    {"access-control-request-method", 29},
    {"origin", 6},
    {"access-control-request-private-network", 38},
    {"authorization", 13},
    {"pragma", 6},
    {"cache-control", 13},
    {"if-match", 8},
    {"if-none-match", 13},
    {"if-modified-since", 17},
    {"if-unmodified-since", 19},
    {"if-range", 8},
    {"referer", 7},
    {"accept-encoding", 15},
    {"content-encoding", 16},
    {"accept", 6},
    {"grpc-accept-encoding", 20},
    {"authentication", 14},
};
inline constexpr u32 kInlineRequestHeaderTableSize =
    sizeof(kInlineRequestHeaders) / sizeof(kInlineRequestHeaders[0]);

inline i32 request_policy_inline_request_header_index(const u8* p, u32 n) {
    for (u32 i = 0; i < kInlineRequestHeaderTableSize; i++) {
        if (request_policy_name_eq(
                p, n, kInlineRequestHeaders[i].name, kInlineRequestHeaders[i].len)) {
            range_int<0, __int128_t{INT32_MAX} + 1> idx;
            if (!idx.try_set(i)) return -1;
            return idx.to<int>();
        }
    }
    return -1;
}

// Parse and validate the policy's framing before it can acquire an upstream
// slot. The existing HTTP parser intentionally accepts identical duplicate
// Content-Length fields; nginx's fixed policy does not, so count the raw fields
// here and fail closed. The request buffer remains untouched by this function.
inline RequestPolicyBodyState inspect_request_policy_body(const Connection& conn, u16 policy_id) {
    if (policy_id == 0 || !request_policy_is_supported(policy_id) ||
        conn.protocol == ConnProtocol::Http2 ||
        conn.req_http_version != std::to_underlying(HttpVersion::Http11) ||
        conn.recv_slice.empty() || conn.send_slice.empty())
        return RequestPolicyBodyState::Invalid;
    // ID4 targets Envoy's cleartext (non-TLS) listener profile only (see the
    // `apply_preserve_host_lowercase_request_policy` guard and the
    // `Http11PreserveHostLowercase` contract comment); reject it here, in
    // the pre-body admission path, rather than only at materialization.
    // `handle_jit_outcome` calls this inspector first and parks a `Waiting`
    // result in `on_request_policy_body_recvd` for an incomplete
    // fixed-length body, so a materialization-only guard lets a slow client
    // hold the connection and receive buffer open for an ID4/TLS
    // combination that is already known to be invalid, waiting for the rest
    // of a body that will only ever be rejected once complete (Codex
    // sweep-10 review, PR #696). Failing closed here, before any Waiting
    // determination below, means the response is sent as soon as the
    // headers admit the request, with no dependence on the client ever
    // finishing the body.
    if (policy_id == std::to_underlying(RequestPolicyId::Http11PreserveHostLowercase) &&
        conn.tls_active)
        return RequestPolicyBodyState::Invalid;
    const u8* data = conn.recv_buf.data();
    const u32 len = conn.recv_buf.len();
    HttpParser parser;
    ParsedRequest req;
    parser.reset();
    if (parser.parse(data, len, &req) != ParseStatus::Complete || req.path.ptr == nullptr ||
        req.path.len.value() == 0 || req.path.ptr[0] != '/')
        return RequestPolicyBodyState::Invalid;
    // ID4 (host: .preserve) only: HTTP request targets cannot carry a URI
    // fragment (RFC 7230 §5.3); `apply_preserve_host_lowercase_request_
    // policy`'s own check (below) is retained as defense in depth. Moved
    // here, ahead of any Waiting-producing check, so a fragment-bearing
    // target paired with an incomplete fixed-length body fails closed
    // immediately instead of waiting for the rest of the body to arrive
    // (Codex sweep-12 review, PR #696, following the sweep-10/11 pattern
    // for the identical class of issue).
    if (request_policy_preserves_host(policy_id) && req.target_has_fragment)
        return RequestPolicyBodyState::Invalid;
    // ID3 is a retained ordinary-header serializer for the single bounded
    // bodyless GET profile.  Explicit Content-Length (including zero), other
    // methods, and upload/body states remain closed.
    if (request_policy_trims_sp_preserves_htab(policy_id) &&
        (req.method != HttpMethod::GET || req.has_content_length || req.chunked ||
         conn.req_body_mode != BodyMode::None || conn.req_body_remaining != 0))
        return RequestPolicyBodyState::Invalid;

    Http1BufferExtent parsed_extent;
    if (!parsed_extent.try_set_at_most(range_int{parser.header_end}, range_int{len}) ||
        parsed_extent < 2)
        return RequestPolicyBodyState::Invalid;
    const u8* end = data + parsed_extent.index();
    const u8* last = end - 1;
    const u8* line_end = data;
    while (line_end < last && !(line_end[0] == '\r' && line_end[1] == '\n')) line_end++;
    if (line_end == last) return RequestPolicyBodyState::Invalid;

    range_int<0, __int128_t{kMaxHeaders} + 1> cl_count;
    bool has_te = false;
    bool has_expect = false;
    bool has_upgrade = false;
    bool upgrade_value_nonempty = false;
    bool connection_nominates_upgrade = false;
    // ID4 (host: .preserve) only: a second physical `X-Forwarded-Proto`
    // field (`apply_preserve_host_lowercase_request_policy`'s own check is
    // retained as defense in depth) and a `Connection` value nominating a
    // protected name (content-length/host/the three forwarded-provenance
    // headers/a pseudo-header-shaped token -- see
    // `request_policy_connection_nomination_is_protected`) are tracked/
    // checked here too, for the same reason as the Host check below (Codex
    // sweep-12 review, PR #696).
    range_int<0, __int128_t{kMaxHeaders} + 1> xfp_count;
    bool seen_inline_request_header[kInlineRequestHeaderTableSize] = {};
    bool inline_request_header_duplicated[kInlineRequestHeaderTableSize] = {};
    // ID4 (host: .preserve) only: tracked here, ahead of any Waiting-
    // producing check below, so a request whose Host shape is already known
    // to be invalid (missing, duplicated, or an invalid authority such as
    // `victim/path`) fails closed immediately rather than waiting for the
    // rest of an incomplete fixed-length body to arrive -- the same
    // materialization-time check `apply_preserve_host_lowercase_request_
    // policy`'s own Pass 1 performs, done here early enough to preempt
    // `Waiting` (Codex sweep-11 review, PR #696, following the sweep-10 TLS
    // guard's pattern for the identical class of issue).
    range_int<0, __int128_t{kMaxHeaders} + 1> host_count;
    const u8* host_value_start = nullptr;
    u32 host_value_len = 0;
    const u8* hs = line_end + 2;
    const u8* header_end = end - 2;
    while (hs < header_end) {
        const u8* le = hs;
        while (le < last && !(le[0] == '\r' && le[1] == '\n')) le++;
        if (le == last || le == hs) return RequestPolicyBodyState::Invalid;
        const u8* colon = hs;
        while (colon < le && *colon != ':') colon++;
        if (colon == hs || colon == le) return RequestPolicyBodyState::Invalid;
        range_int<0, __int128_t{UINT32_MAX} + 1> name_span;
        if (!name_span.try_set(colon - hs)) return RequestPolicyBodyState::Invalid;
        const auto name_len = name_span.to<decltype(UINT32_MAX)>();
        if (request_policy_name_eq(hs, name_len, "content-length", 14))
            if (!cl_count.try_set((cl_count + range_constant<1>()).value()))
                return RequestPolicyBodyState::Invalid;
        if (request_policy_name_eq(hs, name_len, "transfer-encoding", 17))
            return RequestPolicyBodyState::Invalid;
        if (request_policy_preserves_host(policy_id)) {
            const i32 inline_idx = request_policy_inline_request_header_index(hs, name_len);
            if (inline_idx >= 0) {
                if (seen_inline_request_header[inline_idx])
                    inline_request_header_duplicated[inline_idx] = true;
                seen_inline_request_header[inline_idx] = true;
            }
            if (request_policy_name_eq(hs, name_len, "x-forwarded-proto", 17))
                if (!xfp_count.try_set((xfp_count + range_constant<1>()).value()))
                    return RequestPolicyBodyState::Invalid;
        }
        if (request_policy_name_eq(hs, name_len, "host", 4)) {
            if (!host_count.try_set((host_count + range_constant<1>()).value()))
                return RequestPolicyBodyState::Invalid;
            const u8* host_start = colon + 1;
            const u8* host_end_trim = le;
            request_policy_trim_ows(host_start, host_end_trim);
            host_value_start = host_start;
            const i64 host_span = host_end_trim - host_start;
            if (!range_int{host_span}.to(&host_value_len)) return RequestPolicyBodyState::Invalid;
        }
        // Every `te` field is admitted here regardless of its value (see the
        // `has_te` gate below): the serializer decides `te`'s fate as one
        // request-wide question, not per physical field -- whether *any*
        // field anywhere on the request carries a "trailers" token -- and
        // when so, canonicalizes to exactly one `te: trailers` line at the
        // *first* physical TE field's position, dropping every other field
        // regardless of its own value (Codex sweep-13 review, PR #696:
        // an earlier revision of this comment described independent
        // per-field evaluation, which is not what the serializer does).
        // Admission here only needs to know whether this is a preserve-host
        // policy capable of that handling.
        has_te |= request_policy_name_eq(hs, name_len, "te", 2);
        if (request_policy_name_eq(hs, name_len, "connection", 10)) {
            const u8* value_start = colon + 1;
            const u8* value_end = le;
            request_policy_trim_ows(value_start, value_end);
            // A raw "upgrade" token survives this scan even when a sibling
            // "close" token has already cleared `conn.req_wants_upgrade`
            // (the parser treats "close" as contradicting "upgrade" for the
            // 101-tunnel decision). Envoy's own `Utility::isUpgrade` does not
            // care whether "close" is also present -- it observes the
            // "upgrade" token plus a non-empty Upgrade header alone -- so
            // this shape must not be silently rewritten into ordinary
            // traffic below.
            connection_nominates_upgrade |=
                request_policy_comma_value_has_token(value_start, value_end, "upgrade", 7);
            // ID4 (host: .preserve) only: fail the whole request closed on
            // a nomination of a protected name (content-length, host, the
            // three forwarded-provenance headers, or a pseudo-header-shaped
            // token) as each token is scanned, mirroring
            // `apply_preserve_host_lowercase_request_policy`'s own Pass 1
            // (retained there as defense in depth) -- moved here, ahead of
            // any Waiting-producing check, for the same reason as the Host
            // check above (Codex sweep-12 review, PR #696).
            if (request_policy_preserves_host(policy_id)) {
                const u8* tok = value_start;
                while (tok <= value_end) {
                    const u8* tok_end = tok;
                    while (tok_end < value_end && *tok_end != ',') tok_end++;
                    const u8* t0 = tok;
                    const u8* t1 = tok_end;
                    while (t0 < t1 && (*t0 == ' ' || *t0 == '\t')) t0++;
                    while (t1 > t0 && (t1[-1] == ' ' || t1[-1] == '\t')) t1--;
                    range_int<0, __int128_t{UINT32_MAX} + 1> tok_span;
                    if (t1 > t0 && (!tok_span.try_set(t1 - t0) ||
                                    request_policy_connection_nomination_is_protected(
                                        t0, tok_span.to<decltype(UINT32_MAX)>())))
                        return RequestPolicyBodyState::Invalid;
                    if (tok_end >= value_end) break;
                    tok = tok_end + 1;
                }
            }
        }
        // An empty or OWS-only `Expect` field carries no expectation at all
        // (RFC 9110 defines only the "100-continue" expect-value; an empty
        // string is not it), so it must not gate this fixed-length body's
        // admission below -- the serializer already strips every `Expect`
        // field via `drop_fixed` regardless of value, so this harmless shape
        // (most commonly paired with `Content-Length: 0`) has nothing left
        // to negotiate and should be admitted exactly like a request with no
        // `Expect` header at all, rather than forced into the unsupported
        // 100-continue interim-response path. Base admission on a
        // semantically present value (non-empty once trimmed), not raw
        // field-name presence (Codex round-9 review, PR #696).
        if (request_policy_name_eq(hs, name_len, "expect", 6)) {
            const u8* expect_value_start = colon + 1;
            const u8* expect_value_end = le;
            request_policy_trim_ows(expect_value_start, expect_value_end);
            has_expect |= expect_value_start != expect_value_end;
        }
        // `req.has_upgrade_header` walks the value as a comma-separated
        // token list and only sets the flag when it finds an actual
        // non-comma, non-OWS token (Codex sweep-8 review, PR #696): a value
        // consisting solely of commas and/or OWS, such as "," or ", ,", has
        // every character consumed by the tokenizer's own delimiter-skipping
        // loop before a token start is ever recorded, so the flag stays
        // false even though the field's trimmed raw value is non-empty. Base
        // presence here on that trimmed raw value directly instead (mirroring
        // the `Expect` handling just above), so a comma-only `Upgrade` value
        // still counts as semantically present for the genuine-upgrade check
        // below.
        if (request_policy_name_eq(hs, name_len, "upgrade", 7)) {
            const u8* upgrade_value_start = colon + 1;
            const u8* upgrade_value_end = le;
            request_policy_trim_ows(upgrade_value_start, upgrade_value_end);
            upgrade_value_nonempty |= upgrade_value_start != upgrade_value_end;
        }
        has_upgrade |= request_policy_name_eq(hs, name_len, "upgrade", 7);
        hs = le + 2;
    }
    // ID4 (host: .preserve) only: exactly one Host field with a non-empty,
    // Envoy-`authorityIsValid`-shaped value (`request_policy_host_authority_
    // is_valid`, shared with the serializer's own Pass 1 check below) is
    // required -- missing, duplicated, or malformed (e.g. `victim/path`,
    // which is not a valid authority) all fail closed here, before the
    // bodyless early return and any Waiting-producing check further down
    // (Codex sweep-11 review, PR #696).
    if (request_policy_preserves_host(policy_id) &&
        (host_count != 1 || host_value_len == 0 ||
         !request_policy_host_authority_is_valid(host_value_start, host_value_len)))
        return RequestPolicyBodyState::Invalid;
    // ID4 (host: .preserve) only: more than one physical X-Forwarded-Proto
    // field fails closed unconditionally (`apply_preserve_host_lowercase_
    // request_policy`'s own check is retained as defense in depth) -- moved
    // here for the same reason as the Host check above (Codex sweep-12
    // review, PR #696).
    if (request_policy_preserves_host(policy_id) && xfp_count > 1)
        return RequestPolicyBodyState::Invalid;
    // ID4 (host: .preserve) only: a duplicated physical occurrence of any
    // other Envoy inline-slot header name (see `kInlineRequestHeaders`)
    // fails closed unless the client's Connection value also nominates that
    // name, in which case every physical occurrence is dropped and no
    // duplicate reaches the wire (`apply_preserve_host_lowercase_request_
    // policy`'s own check is retained as defense in depth) -- moved here
    // for the same reason as the checks above (Codex sweep-12 review, PR
    // #696).
    if (request_policy_preserves_host(policy_id)) {
        auto name_nominated = [&](const u8* name, u32 name_len) {
            const u8* hs2 = line_end + 2;
            while (hs2 < header_end) {
                const u8* le2 = hs2;
                while (le2 + 1 < end && !(le2[0] == '\r' && le2[1] == '\n')) le2++;
                const u8* colon2 = hs2;
                while (colon2 < le2 && *colon2 != ':') colon2++;
                range_int<0, __int128_t{UINT32_MAX} + 1> hname_span;
                if (!hname_span.try_set(colon2 - hs2)) return false;
                const auto hname_len = hname_span.to<decltype(name_len)>();
                if (request_policy_name_eq(hs2, hname_len, "connection", 10)) {
                    const u8* value_start2 = colon2 + 1;
                    const u8* value_end2 = le2;
                    request_policy_trim_ows(value_start2, value_end2);
                    if (request_policy_comma_value_has_token(value_start2,
                                                             value_end2,
                                                             reinterpret_cast<const char*>(name),
                                                             name_len))
                        return true;
                }
                hs2 = le2 + 2;
            }
            return false;
        };
        for (u32 i = 0; i < kInlineRequestHeaderTableSize; i++) {
            if (!inline_request_header_duplicated[i]) continue;
            const RequestPolicyInlineHeaderEntry& entry = kInlineRequestHeaders[i];
            if (!name_nominated(reinterpret_cast<const u8*>(entry.name), entry.len))
                return RequestPolicyBodyState::Invalid;
        }
    }
    // ID4 (host: .preserve) only: a `Connection` value that nominates
    // "upgrade" alongside "close" (or on its own), together with a
    // semantically-present (non-empty/non-OWS) `Upgrade` header
    // (`upgrade_value_nonempty` above, computed directly from the field's
    // trimmed raw value rather than the parser's own token-skipping
    // `req.has_upgrade_header`, which misses a comma-only value -- an empty
    // or OWS-only value requests no protocol and must not gate this
    // rejection), is a genuine upgrade request per Envoy's own
    // `Utility::isUpgrade` (which ignores "close" entirely). Rut's
    // request_policy path has no upgrade-tunnel capability, so this shape
    // must fail closed rather than being silently rewritten into an ordinary
    // request with both headers dropped. This must run before the bodyless
    // early return below (and does not depend on `conn.req_wants_upgrade`,
    // checked next, which alone would miss it): a bodyless
    // `Connection: close, upgrade` request with a non-empty `Upgrade` value
    // is exactly this genuine-upgrade shape, and `conn.req_wants_upgrade` is
    // false for it because the parser lets "close" suppress that flag. Every
    // other supported policy's own closed Upgrade contract (rejecting any
    // Upgrade header outright) is unrelated to Envoy's isUpgrade semantics
    // and stays below, scoped to the body-carrying path only, exactly as
    // before (this PR does not touch that non-Envoy-oracle profile).
    if (request_policy_preserves_host(policy_id) && upgrade_value_nonempty &&
        connection_nominates_upgrade)
        return RequestPolicyBodyState::Invalid;
    if (conn.req_wants_upgrade || cl_count > 1) return RequestPolicyBodyState::Invalid;
    if (cl_count == 0) {
        if (conn.req_body_mode != BodyMode::None) return RequestPolicyBodyState::Invalid;
        return RequestPolicyBodyState::Complete;
    }
    if (has_expect) return RequestPolicyBodyState::Invalid;
    // A bare `Upgrade` header without an actual upgrade nomination is not
    // rejected for ID4 (the genuine-upgrade shape was already fail-closed
    // above, unconditionally on body framing) -- "admitted" means only that
    // the request is not rejected for it, not that the header reaches the
    // wire: ID4's serializer always strips every `Upgrade` field
    // unconditionally (`drop_fixed`), nominated or not, so it never appears
    // in the forwarded request. This is a deliberate divergence from Envoy,
    // which forwards a bare `Upgrade` header unchanged on the wire (Rut's
    // request_policy path has no upgrade-tunnel capability to preserve it
    // for, Codex sweep-13 review, PR #696, correcting an earlier revision of
    // this comment that could be misread as claiming Rut also forwards it
    // unchanged). Every other supported policy keeps the original closed
    // contract of rejecting any `Upgrade` header outright on this
    // body-carrying path, matching its own prior tested behavior.
    if (!request_policy_preserves_host(policy_id) && has_upgrade)
        return RequestPolicyBodyState::Invalid;
    if (has_te && !request_policy_preserves_host(policy_id)) return RequestPolicyBodyState::Invalid;
    Http1BufferExtent body, required;
    if (!req.has_content_length || !body.try_set(req.content_length) ||
        !required.try_set_at_most(range_int{parser.header_end} + body,
                                  range_int{conn.recv_buf.capacity_u32()}) ||
        (request_policy_places_content_length_after_host(policy_id) && body == 0))
        return RequestPolicyBodyState::Invalid;
    // INVARIANT: every rejection above this line depends only on headers,
    // the request line, or connection state already known before any body
    // byte has necessarily arrived -- never on the content of body bytes
    // themselves. `Waiting` below means only "the declared body hasn't
    // fully arrived yet", never "still deciding whether this request is
    // admissible": TLS (sweep-10), Host shape (sweep-11), and fragment
    // targets/X-Forwarded-Proto duplicates/protected Connection nominations/
    // duplicated inline headers (sweep-12) were all moved above this point
    // for exactly this reason, after Codex found the same bug class three
    // times -- a slow client holding the connection and receive slice open
    // for a request the headers alone already prove must be rejected. A new
    // ID4 (or other policy) admission check that only needs header/request-
    // line/connection-state facts must be added above this line, not below
    // it, even if the natural place to compute it happens to be here. The
    // one known exception is the exact rewritten-size-vs-capacity check
    // `apply_preserve_host_lowercase_request_policy`'s two-pass measuring
    // loop performs: it is header-length-and-declared-content-length-
    // derived in principle (never touches actual body byte values), but
    // extracting it here would require either duplicating that loop's ~250
    // lines of per-header rewrite decisions (recreating the exact
    // measure/write divergence risk the sweep-6 single-shared-loop design
    // was built to eliminate) or a dedicated refactor into a dual-purpose
    // shared helper -- deliberately deferred to its own review rather than
    // folded into this sweep; the request still cannot exceed
    // `conn.recv_buf.capacity()` in its *original*, unrewritten size (the
    // check just above this comment), bounding how much a client can force
    // this one path to wait.
    if (required > conn.recv_buf.len()) return RequestPolicyBodyState::Waiting;
    if (conn.req_body_mode == BodyMode::ContentLength && conn.req_body_remaining != 0)
        return RequestPolicyBodyState::Waiting;
    if (conn.req_body_mode != BodyMode::ContentLength && req.content_length != 0)
        return RequestPolicyBodyState::Invalid;
    return RequestPolicyBodyState::Complete;
}

// ID4 (Http11PreserveHostLowercase): the Envoy-compatible H1 profile. Unlike
// every other supported policy, it keeps the client's Host header instead of
// writing the upstream endpoint. It lowercases every forwarded header name,
// drops Envoy's hop-by-hop set (host is re-emitted separately; connection,
// keep-alive, proxy-connection, expect, upgrade, and any header nominated by
// the client's Connection header value are dropped -- `transfer-encoding` is
// NOT among the dropped names: `inspect_request_policy_body` rejects any
// `transfer-encoding` field outright (`RequestPolicyBodyState::Invalid`)
// before this serializer ever runs, even for a bodyless request, so a
// request carrying it never reaches this drop logic at all; this is the one
// fixed-list name that is fail-closed rather than stripped, matching every
// other supported policy's own closed contract for it (Codex sweep-11
// review, PR #696: an earlier revision of this comment described it as
// dropped here alongside the others, which the inspector's unconditional
// rejection makes both inaccurate and dead code -- see the explicit
// fail-closed branch in the emission loop below),
// except a nomination of `content-length`, `host`, `x-forwarded-for`,
// `x-forwarded-host`, or `x-forwarded-proto`, or a pseudo-header-shaped
// nomination (first byte `:`), each of which fails the whole request closed
// instead — see the nomination loop below for why per header; a nomination
// of `te` is not in this fail-closed set and is not dropped outright either
// -- Envoy's own `sanitizeConnectionHeader` (source/common/http/utility.cc)
// special-cases it the same way `sanitizeTEHeader` does, so the trailers
// check below decides its fate regardless of the nomination, Codex round-8
// review, PR #696), keeps a single canonical `te: trailers` line, emitted at
// the *first* physical `TE` field's position, whenever any physical TE
// field's value carries a "trailers" token (matching Envoy's inline header
// storage, where `HeaderMapImpl::insertByKey` places a name's one inline
// slot at its first physical occurrence and every later duplicate coalesces
// into it rather than appending a second line — e.g. `TE: gzip`,
// `X-Middle: 1`, `TE: trailers` forwards `te: trailers` before `x-middle`,
// not after it), drops the fixed seventeen-name set of client-supplied
// headers Envoy's own `mutateRequestHeaders` sanitizes for a non-internal,
// non-edge external request on a cleartext listener (`x-envoy-internal`,
// the fourteen `cleanInternalHeaders` `x-envoy-*` names,
// `x-forwarded-client-cert`, and `x-envoy-external-address`; see
// `request_policy_is_stripped_client_envoy_header` above), fails the whole
// request closed on a second physical occurrence of any other Envoy inline
// request header (see `request_policy_inline_request_header_index` above;
// Envoy coalesces these into one wire value, and this profile does not
// replicate that coalescing), and overwrites `x-forwarded-proto` in place
// at its original physical position with `x-forwarded-proto: http` when the
// client's single field's trimmed value is not a syntactically valid scheme
// (case-insensitively exactly "http" or "https", matching Envoy's own
// `Utility::schemeIsValid`; empty, OWS-only, or any other non-scheme value
// such as "http,https" all count as invalid, matching Envoy's own inline
// `x-forwarded-proto` slot, which is overwritten in place rather than
// cleared and re-appended), appending that default as the last header only
// when the client sent no `x-forwarded-proto` field at all; a valid
// client-supplied value passes through unchanged, in its original position,
// without case normalization). Fails closed with no upstream bytes
// touched unless exactly one non-empty Host header is present. A
// body-carrying request with a client `Expect` header whose trimmed value is
// non-empty is also outside this profile's admitted shape today:
// `inspect_request_policy_body` rejects such a value once a validated
// Content-Length is present, because Rut has no `100 Continue`
// interim-response flow to negotiate the body with the client first (unlike
// Envoy, which sends the interim response and then applies this same
// hop-by-hop drop). An empty or OWS-only `Expect` field carries no actual
// expectation (RFC 9110 defines only the "100-continue" expect-value), so
// `inspect_request_policy_body` treats it as semantically absent: the body
// is admitted and the field is still stripped like any other `Expect`
// field. Only the nonempty-value shape gets a fail-closed rejection rather
// than a byte-accurate Envoy match; see `docs/envoy-converter.md`'s "Known
// capability dependencies".
inline bool apply_preserve_host_lowercase_request_policy(Connection& conn, u16 policy_id) {
    // ID4 targets Envoy's cleartext (non-TLS) listener profile specifically:
    // the trailing `x-forwarded-proto: http` synthesis below (and the
    // in-place overwrite of an invalid/empty client-supplied value) is
    // connection-derived from that cleartext assumption, not from the
    // client's own claim. Forwarding a hardcoded "http" scheme upstream on a
    // connection this runtime itself terminated with TLS would misinform the
    // origin about the connection's real security property (Codex sweep-8
    // review, PR #696) -- the fix is not to synthesize "https" instead
    // (nothing else in this profile has been validated against a TLS
    // listener's shape), but to fail this cleartext-only profile closed
    // before any rewrite or upstream contact, the same way every other
    // unsupported combination in this function does. The `.rut` language has
    // no TLS-listener declaration for a compile-time check to key off
    // (`listen` carries only an address and port), so this is a runtime-only
    // guard; it covers a hand-written route or direct-RIR caller that
    // selects ID4 on a connection this runtime accepted over TLS.
    // `inspect_request_policy_body` (Codex sweep-10 review, PR #696) applies
    // the identical exclusion earlier, in the pre-body admission path, so a
    // TLS/ID4 request with an incomplete body fails closed immediately
    // rather than waiting for the rest of the body to arrive; the check
    // here is retained too, since this function can be reached directly.
    if (policy_id == std::to_underlying(RequestPolicyId::Http11PreserveHostLowercase) &&
        conn.tls_active)
        return false;
    if (inspect_request_policy_body(conn, policy_id) != RequestPolicyBodyState::Complete)
        return false;

    struct ScratchResetGuard {
        Connection& conn;
        bool committed = false;
        ~ScratchResetGuard() {
            if (!committed) conn.send_buf.reset();
        }
    } scratch_guard{conn};

    const u8* data = conn.recv_buf.data();
    const u32 len = conn.recv_buf.len();
    HttpParser parser;
    ParsedRequest req;
    parser.reset();
    if (parser.parse(data, len, &req) != ParseStatus::Complete) return false;
    // HTTP request targets cannot carry a URI fragment (RFC 7230 §5.3); Envoy
    // rejects this shape rather than forwarding it, and route selection above
    // already matched only the pre-fragment canonical path, so forwarding the
    // raw fragment-bearing target here would let routing and the origin
    // observe different target interpretations of the same request.
    // `inspect_request_policy_body` (Codex sweep-12 review, PR #696) applies
    // the identical check earlier, in the pre-body admission path, so a
    // fragment-bearing target paired with an incomplete fixed-length body
    // fails closed immediately rather than waiting for the rest of the
    // body; the check here is retained too, as defense in depth.
    if (req.target_has_fragment) return false;
    const auto total = range_int{len};
    const auto body_start = range_int{parser.header_end};
    Http1BufferExtent body, request_end;
    if (!body.try_set(req.has_content_length ? req.content_length : 0) ||
        !request_end.try_set_at_most(body_start + body, total))
        return false;
    const auto suffix = (total - request_end).max(range_constant<0>());
    const u8* end = data + body_start.index();
    const u8* line_end = data;
    while (line_end + 1 < end && !(line_end[0] == '\r' && line_end[1] == '\n')) line_end++;
    const u8* path_ptr = reinterpret_cast<const u8*>(req.path.ptr);
    if (line_end + 1 >= end || path_ptr < data || path_ptr + req.path.len.value() > line_end)
        return false;
    const u8* header_end = end - 2;

    // Pass 1: locate the single client Host header and fail closed on any
    // Connection-nominated protected name. `kMaxHeaders` bounds the number
    // of physical header *fields* this parser stores, not the number of
    // comma-separated *tokens* one Connection field's value can carry -- a
    // syntactically valid request can nominate far more than 64 names in a
    // single field, so nominations are validated token-by-token as they are
    // scanned here rather than collected into a fixed-size array (Codex
    // sweep-1 review, PR #696: the previous `NominatedName nominated[
    // kMaxHeaders]` array made a 65th nonempty token -- even a harmless,
    // repeated one -- fail the whole request closed with no protected name
    // involved at all). Membership queries for a specific name (`
    // name_nominated` below) instead rescan the request's Connection
    // field(s) directly, bounding total work by the request's own header
    // bytes rather than a fixed token count.
    range_int<0, __int128_t{kMaxHeaders} + 1> host_count;
    range_int<0, __int128_t{kMaxHeaders} + 1> xfp_count;
    const u8* host_value_start = nullptr;
    u32 host_value_len = 0;
    // Whether any physical `TE` field's comma-separated value contains a
    // "trailers" token. Computed up front because the canonical `te:
    // trailers` line (when warranted) must be emitted at the *first*
    // physical TE field's position below, which may precede the field that
    // actually carries the token (e.g. `TE: gzip`, `X-Middle: 1`,
    // `TE: trailers`).
    bool any_te_trailers = false;
    // Envoy's inline request-header slots (see
    // `request_policy_inline_request_header_index` above) coalesce a second
    // physical field into the first rather than forwarding a duplicate line;
    // this profile fails the request closed instead of risking upstream
    // bytes that silently diverge from that coalescing -- but only when the
    // name is actually going to reach the wire. A name the client's
    // `Connection` value nominates is dropped along with every one of its
    // physical fields regardless of how many there are (Codex sweep-2
    // review, PR #696: `Connection: x-request-id` plus two `X-Request-Id`
    // fields must forward neither, not 400 before either field is even
    // known to be dropped), so duplication is only recorded here and
    // resolved against nomination once every Connection field has been
    // scanned (see the `inline_request_header_duplicated` check below,
    // after `name_nominated` is defined).
    bool seen_inline_request_header[kInlineRequestHeaderTableSize] = {};
    bool inline_request_header_duplicated[kInlineRequestHeaderTableSize] = {};
    {
        const u8* hs = line_end + 2;
        while (hs < header_end) {
            const u8* le = hs;
            while (le + 1 < end && !(le[0] == '\r' && le[1] == '\n')) le++;
            if (le + 1 >= end || le <= hs) return false;
            const u8* colon = hs;
            while (colon < le && *colon != ':') colon++;
            if (colon == hs || colon == le) return false;
            range_int<0, __int128_t{UINT32_MAX} + 1> name_span;
            if (!name_span.try_set(colon - hs)) return false;
            const auto name_len = name_span.to<decltype(UINT32_MAX)>();
            const u8* value_start = colon + 1;
            const u8* value_end = le;
            while (value_start < value_end && (*value_start == ' ' || *value_start == '\t'))
                value_start++;
            while (value_end > value_start && (value_end[-1] == ' ' || value_end[-1] == '\t'))
                value_end--;
            const i32 inline_idx = request_policy_inline_request_header_index(hs, name_len);
            if (inline_idx >= 0) {
                if (seen_inline_request_header[inline_idx])
                    inline_request_header_duplicated[inline_idx] = true;
                seen_inline_request_header[inline_idx] = true;
            }
            if (request_policy_name_eq(hs, name_len, "host", 4)) {
                if (!host_count.try_set((host_count + range_constant<1>()).value())) return false;
                host_value_start = value_start;
                const i64 host_span = value_end - value_start;
                if (!range_int{host_span}.to(&host_value_len)) return false;
            } else if (request_policy_name_eq(hs, name_len, "x-forwarded-proto", 17)) {
                if (!xfp_count.try_set((xfp_count + range_constant<1>()).value())) return false;
            } else if (request_policy_name_eq(hs, name_len, "te", 2)) {
                if (request_policy_comma_value_has_token(value_start, value_end, "trailers", 8))
                    any_te_trailers = true;
            } else if (request_policy_name_eq(hs, name_len, "connection", 10)) {
                // Fail closed on a protected nomination as each token is
                // scanned (see `request_policy_connection_nomination_is_
                // protected` for the fixed set and why each name in it must
                // refuse the whole request rather than merely be dropped).
                // Every other token needs no further action here: it is
                // either handled by its own dedicated logic elsewhere in
                // this function (a `te`/`upgrade` nomination) or simply
                // dropped along with its own field below via
                // `name_nominated`'s rescan. `inspect_request_policy_body`
                // (Codex sweep-12 review, PR #696) applies the identical
                // scan earlier, in the pre-body admission path; the scan
                // here is retained too, as defense in depth.
                const u8* tok = value_start;
                while (tok <= value_end) {
                    const u8* tok_end = tok;
                    while (tok_end < value_end && *tok_end != ',') tok_end++;
                    const u8* t0 = tok;
                    const u8* t1 = tok_end;
                    while (t0 < t1 && (*t0 == ' ' || *t0 == '\t')) t0++;
                    while (t1 > t0 && (t1[-1] == ' ' || t1[-1] == '\t')) t1--;
                    range_int<0, __int128_t{UINT32_MAX} + 1> tok_span;
                    if (t1 > t0 && (!tok_span.try_set(t1 - t0) ||
                                    request_policy_connection_nomination_is_protected(
                                        t0, tok_span.to<decltype(UINT32_MAX)>())))
                        return false;
                    if (tok_end >= value_end) break;
                    tok = tok_end + 1;
                }
            }
            hs = le + 2;
        }
    }
    // `inspect_request_policy_body` (Codex sweep-11 review, PR #696) applies
    // the identical check earlier, in the pre-body admission path, so an
    // invalid Host shape paired with an incomplete fixed-length body fails
    // closed immediately rather than waiting for the rest of the body; the
    // check here is retained too, as defense in depth, the same way the
    // sweep-10 TLS guard is kept in both places.
    if (host_count != 1 || host_value_len == 0 ||
        !request_policy_host_authority_is_valid(host_value_start, host_value_len))
        return false;
    // Envoy stores X-Forwarded-Proto as a single inline header: a second
    // client-supplied field is not kept as a separate line but coalesced
    // into the same logical value with a "," delimiter before upstream
    // encoding (`HeaderMapImpl::appendCopy`/`delimiterByHeader`,
    // source/common/http/header_map_impl.cc). This profile does not
    // replicate that coalescing, so more than one physical field is refused
    // outright rather than risking an origin observing a different,
    // first-or-last-duplicate scheme than an Envoy-parity client intended.
    // `inspect_request_policy_body` (Codex sweep-12 review, PR #696) applies
    // the identical check earlier, in the pre-body admission path; the
    // check here is retained too, as defense in depth.
    if (xfp_count > 1) return false;

    // Pass 1 above already failed the whole request closed for every
    // Connection nomination this profile cannot safely honor by simply
    // omitting the header:
    //  - content-length also drives how many body bytes this function copies
    //    onto the wire; if the header line were dropped while the (already
    //    validated, already-buffered) body bytes were still forwarded, the
    //    persistent upstream connection would receive unframed bytes it
    //    could parse as the start of a second request (request smuggling).
    //  - host is written unconditionally above, before this list is even
    //    consulted; dropping the nominated field but keeping that write
    //    would silently ignore the nomination rather than refuse it, and an
    //    upstream request with no Host at all is invalid HTTP/1.1. Envoy's
    //    own `sanitizeConnectionHeader` does remove the (aliased
    //    `:authority`) header on this nomination, but the resulting
    //    Host-less request is then rejected 400 by its Host-presence check
    //    before the router ever sees it, so the end-to-end behavior this
    //    mirrors is still a fail-closed 400.
    //  - x-forwarded-for / x-forwarded-host / x-forwarded-proto: Envoy's
    //    `sanitizeConnectionHeader` (source/common/http/utility.cc) names
    //    exactly these three headers (`Http::Headers::get().ForwardedFor`,
    //    `.ForwardedHost`, `.ForwardedProto`) and explicitly refuses the
    //    whole request when Connection nominates any of them, rather than
    //    removing it, because doing so could mask the origin of the incoming
    //    request.
    //  - a pseudo-header-shaped nomination (a token beginning with `:`, e.g.
    //    the aliased `:authority`): `sanitizeConnectionHeader` checks
    //    `!token_sv.find(':')` (true exactly when the token's first byte is
    //    `:`) immediately alongside the three Forwarded* names above and
    //    fails the same way. This is not merely an HTTP/2 concern -- the
    //    colon-prefixed spelling is just bytes in an H1 `Connection` header
    //    value, which Rut's parser accepts same as any other token -- so it
    //    must fail closed here too rather than being silently ignored
    //    because it never matches a real forwarded header name.

    // Whether `name` is nominated by any client Connection field's
    // comma-separated token list. Rescans the request's raw header bytes
    // directly, bounded by the request's own header-block size, rather than
    // consulting a fixed-size token array collected up front (Codex sweep-1
    // review, PR #696): a syntactically valid request can nominate far more
    // names than `kMaxHeaders` in a single Connection field, and Pass 1
    // above already rejected every protected name as it scanned, so this
    // only ever needs to answer "is this one, arbitrary, already-admitted
    // name among them" for the header currently being emitted below.
    auto name_nominated = [&](const u8* name, u32 name_len) {
        const u8* hs2 = line_end + 2;
        while (hs2 < header_end) {
            const u8* le2 = hs2;
            while (le2 + 1 < end && !(le2[0] == '\r' && le2[1] == '\n')) le2++;
            const u8* colon2 = hs2;
            while (colon2 < le2 && *colon2 != ':') colon2++;
            range_int<0, __int128_t{UINT32_MAX} + 1> hname_span;
            if (!hname_span.try_set(colon2 - hs2)) return false;
            const auto hname_len = hname_span.to<decltype(name_len)>();
            if (request_policy_name_eq(hs2, hname_len, "connection", 10)) {
                const u8* value_start2 = colon2 + 1;
                const u8* value_end2 = le2;
                while (value_start2 < value_end2 && (*value_start2 == ' ' || *value_start2 == '\t'))
                    value_start2++;
                while (value_end2 > value_start2 &&
                       (value_end2[-1] == ' ' || value_end2[-1] == '\t'))
                    value_end2--;
                if (request_policy_comma_value_has_token(
                        value_start2, value_end2, reinterpret_cast<const char*>(name), name_len))
                    return true;
            }
            hs2 = le2 + 2;
        }
        return false;
    };

    // A duplicated inline-slot name (see the Pass 1 loop above) is only a
    // problem if it is actually going to reach the wire: a name the
    // client's Connection value nominates is dropped along with every one
    // of its physical fields below regardless of how many there were, so no
    // duplicate ever survives to diverge from Envoy's inline coalescing for
    // that name. Fail closed only for a duplicated name that is not
    // nominated (Codex sweep-2 review, PR #696). `inspect_request_policy_
    // body` (Codex sweep-12 review, PR #696) applies the identical
    // duplicate-vs-nominated resolution earlier, in the pre-body admission
    // path; the check here is retained too, as defense in depth.
    for (u32 i = 0; i < kInlineRequestHeaderTableSize; i++) {
        if (!inline_request_header_duplicated[i]) continue;
        const RequestPolicyInlineHeaderEntry& entry = kInlineRequestHeaders[i];
        if (!name_nominated(reinterpret_cast<const u8*>(entry.name), entry.len)) return false;
    }

    // This function writes its rewritten request into `conn.send_buf`,
    // which shares `conn.recv_buf`'s exact physical capacity (both are
    // bound to one `SlicePool::kSliceSize` slice per connection,
    // `include/rut/runtime/epoll_event_loop.h`/`kqueue_event_loop.h`).
    // Several rewrites below can grow a field beyond its original wire
    // bytes: the trailing `x-forwarded-proto: http` line appended when the
    // client sent none; an invalid/empty `x-forwarded-proto` value
    // overwritten in place (`X-Forwarded-Proto:\r\n`, 20 bytes, becomes the
    // 25-byte canonical line); and *any* ordinary retained field whose
    // original colon has no following OWS (`X:a\r\n`, 5 bytes, is
    // re-emitted with the canonical single space, `x: a\r\n`, 6 bytes -- a
    // per-field, unbounded-in-aggregate +1). An earlier revision of this
    // comment tried to bound the total growth at a fixed 25-byte margin;
    // that bound covered only the first case and was wrong for a request
    // with many colon-without-space fields, each contributing its own +1
    // (Codex sweep-6 review, PR #696, correcting Codex sweep-4). Rather
    // than bound the growth at all, this function computes it exactly: the
    // entire rewrite below runs twice, first in "measuring" mode
    // (`measuring` below), which takes every branch exactly as written but
    // has `append` only sum the byte counts it would have written instead
    // of writing them, yielding the *exact* final size; only if that exact
    // size fits is a second, real pass run, taking the identical branches
    // and actually writing the bytes. The two passes share one set of
    // branches by construction (the same `append`/`append_lit`/
    // `append_lower` calls, the same per-header decisions), so they cannot
    // diverge. A request whose exact rewritten size would exceed capacity
    // fails closed the same way -- and with the same 400 status -- as
    // every other admission failure in this function, before any byte is
    // written; this is not a hidden, XFP-specific reduction of the
    // capacity every other policy and the parser's own header/body
    // admission enforce.
    u32 measured_len = 0;
    bool measuring = true;
    auto append = [&](const u8* p, i64 length) {
        range_int<0, __int128_t{UINT32_MAX} + 1> size;
        if (!size.try_set(length)) return false;
        const u32 n = size.to<u32>();
        if (measuring) {
            const auto capacity = range_int(conn.send_buf.capacity_u32());
            const auto end = range_int(measured_len) + range_int(n);
            if (end.value() > capacity.value()) return false;
            measured_len = end.min(capacity).to<u32>();
            return true;
        }
        if (range_int{conn.send_buf.len()} + range_int{n} > conn.send_buf.capacity()) return false;
        return conn.send_buf.write(p, n) == n;
    };
    auto append_lit = [&](const char* p, u32 n) {
        return append(reinterpret_cast<const u8*>(p), n);
    };
    auto append_lower = [&](const u8* p, u32 n) {
        const i64 len = range_int{n}.value();
        for (i64 i = 0; i < len; i++) {
            u8 c = p[i];
            c = ascii_lower(c);
            if (!append(&c, 1)) return false;
        }
        return true;
    };

    u32 new_header_len = 0;
    for (u32 pass = 0; pass < 2; pass++) {
        measuring = (pass == 0);
        measured_len = 0;
        conn.send_buf.reset();
        const i64 method_prefix = path_ptr - data;
        if (!append(data, method_prefix) || !append(path_ptr, req.path.len.value()) ||
            !append_lit(" ", 1) || !append_lit(request_policy_version(policy_id), 8) ||
            !append_lit("\r\n", 2))
            return false;
        if (!append_lit("host: ", 6) || !append(host_value_start, host_value_len) ||
            !append_lit("\r\n", 2))
            return false;

        bool saw_xfp = false;
        // Envoy's TE header is inline storage (`HeaderMap::setTE` overwrites
        // the single logical value, never appends a second physical line),
        // and `HeaderMapImpl::insertByKey` places a newly-created inline
        // entry at the position of the *first* physical occurrence of that
        // name, not wherever a later duplicate happened to appear. So
        // however many physical `TE` fields the client sends, and
        // regardless of which one(s) carry a "trailers" token, at most one
        // canonical `te: trailers` line reaches the wire, and it appears at
        // the first physical TE field's position. `any_te_trailers`
        // (computed in Pass 1 above) already reflects whether any field's
        // value contains that token; `seen_te_field` below tracks whether
        // the current field is that first occurrence.
        bool seen_te_field = false;
        {
            const u8* hs = line_end + 2;
            while (hs < header_end) {
                const u8* le = hs;
                while (le + 1 < end && !(le[0] == '\r' && le[1] == '\n')) le++;
                const u8* colon = hs;
                while (colon < le && *colon != ':') colon++;
                range_int<0, __int128_t{UINT32_MAX} + 1> name_span;
                if (!name_span.try_set(colon - hs)) return false;
                const auto name_len = name_span.to<decltype(UINT32_MAX)>();
                const u8* value_start = colon + 1;
                const u8* value_end = le;
                while (value_start < value_end && (*value_start == ' ' || *value_start == '\t'))
                    value_start++;
                while (value_end > value_start && (value_end[-1] == ' ' || value_end[-1] == '\t'))
                    value_end--;

                const bool is_cl = request_policy_name_eq(hs, name_len, "content-length", 14);
                const bool is_te = request_policy_name_eq(hs, name_len, "te", 2);
                const bool is_xfp = request_policy_name_eq(hs, name_len, "x-forwarded-proto", 17);
                // Unreachable in the ordinary call path -- `apply_request_policy`
                // and this function's own entry both call
                // `inspect_request_policy_body` first, which rejects any
                // `transfer-encoding` field with `Invalid` before this loop
                // ever runs (Codex sweep-11 review, PR #696: an earlier
                // revision of the contract comment above described
                // `transfer-encoding` as dropped here like the other
                // hop-by-hop names, which the inspector's unconditional
                // rejection makes dead code). Kept as an explicit fail-closed
                // branch rather than folded into `drop_fixed` (which would
                // silently strip it and keep forwarding) so a caller that
                // reaches this function directly, bypassing the inspector,
                // still cannot have Transfer-Encoding silently dropped from a
                // body-carrying request -- ambiguous framing must fail the
                // whole request, not forward it reinterpreted as framing-free.
                if (request_policy_name_eq(hs, name_len, "transfer-encoding", 17)) return false;
                const bool drop_fixed =
                    request_policy_name_eq(hs, name_len, "host", 4) ||
                    request_policy_name_eq(hs, name_len, "connection", 10) ||
                    request_policy_name_eq(hs, name_len, "keep-alive", 10) ||
                    request_policy_name_eq(hs, name_len, "proxy-connection", 16) ||
                    request_policy_name_eq(hs, name_len, "expect", 6) ||
                    request_policy_name_eq(hs, name_len, "upgrade", 7) ||
                    request_policy_is_stripped_client_envoy_header(hs, name_len);
                // Envoy's `sanitizeConnectionHeader` splits TE's value on
                // commas and keeps the header only when one token
                // case-insensitively equals "trailers" -- not only when the
                // whole field value does -- and when kept, rewrites it to
                // exactly that canonical lowercase token
                // (`headers.setTE(TEValues.Trailers)`), not the client's
                // original casing or the other comma-joined tokens. Whether
                // *this* field individually carries the token no longer
                // decides whether the canonical line is emitted here (that
                // is `any_te_trailers`, computed once from every physical TE
                // field in Pass 1); it is used only for the position
                // decision below.
                const bool is_first_te = is_te && !seen_te_field;
                if (is_te) seen_te_field = true;
                // The canonical line is emitted exactly once, at the first
                // physical TE field's position, and only when some TE field
                // (this one or a later one) carried a "trailers" token.
                // Every other physical TE field -- first or not, trailers or
                // not -- contributes nothing further and is dropped.
                const bool emit_te_here = is_first_te && any_te_trailers;
                const bool drop_te = is_te && !emit_te_here;
                // HTTP/1.1 senders that emit `TE: trailers` are expected to
                // nominate it in `Connection` too (RFC 9110 §9.6), and
                // Envoy's `sanitizeConnectionHeader`
                // (source/common/http/utility.cc) special-cases exactly
                // this: for a nominated `te` token it does not blindly
                // remove the header like every other nominated name -- it
                // inspects the TE value's comma-separated tokens the same
                // way `sanitizeTEHeader` does, and only drops the header if
                // none of them is "trailers" (`keep_header` stays true
                // otherwise, and `headers.setTE(TEValues.Trailers)` still
                // runs). Folding `te` into the generic `drop_nominated` set
                // would strip the canonical trailers line for this standard
                // wire shape even though `emit_te_here`/`drop_te` above
                // already computed the right outcome; exclude it here and
                // let that existing canonicalization decide instead.
                const bool drop_nominated = !is_te && name_nominated(hs, name_len);
                // A syntactically invalid X-Forwarded-Proto value --
                // empty/OWS-only, or any non-empty value that is not
                // (case-insensitively) exactly "http" or "https" (e.g.
                // "http,https", "ftp") -- carries no usable scheme. Envoy's
                // own `getScheme` (source/common/http/
                // conn_manager_utility.cc, v1.39.1) applies
                // `Utility::schemeIsValid` (`schemeIsHttp(v) ||
                // schemeIsHttps(v)`, both case-insensitive
                // `absl::EqualsIgnoreCase` compares against exactly
                // "http"/"https", so e.g. "HTTPS" is valid but "http,https"
                // is not) to the whole trimmed field value and falls back to
                // the connection-derived default instead of forwarding it
                // when validation fails. Forwarding the malformed value
                // verbatim here would instead hand origins that use this
                // header for redirects or security decisions an
                // attacker-controlled, non-scheme value; Envoy's own
                // `x-forwarded-proto` slot is a single inline entry
                // (`HeaderMap::setForwardedFor`-style setters overwrite in
                // place), so an invalid value doesn't vanish and reappear
                // elsewhere on the wire -- the connection-derived default
                // overwrites it at its original physical position instead.
                // The trailing synthesized default (below, once `saw_xfp`
                // is still unset after this loop) is reserved for a client
                // that sent no `x-forwarded-proto` field at all. A valid
                // value is forwarded as the client sent it (Envoy's own
                // literal `x-forwarded-proto` header text is untouched when
                // already present; only the internal `:scheme`
                // pseudo-header is lowercased), not case-normalized.
                range_int<0, __int128_t{UINT32_MAX} + 1> xfp_span;
                if (!xfp_span.try_set(value_end - value_start)) return false;
                const auto xfp_value_len = xfp_span.to<decltype(UINT32_MAX)>();
                const bool xfp_scheme_valid =
                    is_xfp && (request_policy_name_eq(value_start, xfp_value_len, "http", 4) ||
                               request_policy_name_eq(value_start, xfp_value_len, "https", 5));
                const bool xfp_invalid =
                    is_xfp &&
                    (!xfp_scheme_valid ||
                     policy_id ==
                         std::to_underlying(RequestPolicyId::Http11PreserveHostConnectionProto));
                if (!drop_fixed && !drop_te && !drop_nominated) {
                    if (is_cl) {
                        // Envoy's HTTP/1 codec forwards every header's
                        // stored string value byte for byte
                        // (`headers.iterate(...)` in
                        // `StreamEncoderImpl::encodeHeadersBase`,
                        // `source/common/http/http1/codec_impl.cc`, calls
                        // `header.value().getStringView()`; the parser
                        // stores the wire value directly via `addViaMove` in
                        // `ConnectionImpl::onHeaderValueImpl`, with no
                        // integer-round-trip anywhere in between) rather
                        // than regenerating a canonical decimal spelling
                        // from the parsed integer. A validated
                        // `Content-Length` value such as `0004` therefore
                        // reaches the upstream unchanged, not renumbered to
                        // `4`. `body` (parsed from this same, already
                        // OWS-trimmed `value_start`/`value_end` via
                        // `parse_uint`, which accepts only the digits
                        // `0`-`9` -- a leading `+` or embedded whitespace
                        // still fails parsing and is rejected before this
                        // function is ever reached) continues to bound the
                        // body copy below; only the wire spelling changes
                        // here.
                        if (!append_lit("content-length: ", 16) ||
                            !append(value_start, value_end - value_start) || !append_lit("\r\n", 2))
                            return false;
                    } else if (emit_te_here) {
                        if (!append_lit("te: trailers\r\n", 14)) return false;
                    } else if (xfp_invalid) {
                        if (conn.tls_active) {
                            if (!append_lit("x-forwarded-proto: https\r\n", 26)) return false;
                        } else if (!append_lit("x-forwarded-proto: http\r\n", 25))
                            return false;
                        saw_xfp = true;
                    } else {
                        if (!append_lower(hs, name_len) || !append_lit(": ", 2) ||
                            !append(value_start, value_end - value_start) || !append_lit("\r\n", 2))
                            return false;
                        if (is_xfp) saw_xfp = true;
                    }
                }
                hs = le + 2;
            }
        }
        if (!saw_xfp) {
            if (conn.tls_active) {
                if (!append_lit("x-forwarded-proto: https\r\n", 26)) return false;
            } else if (!append_lit("x-forwarded-proto: http\r\n", 25))
                return false;
        }
        if (!append_lit("\r\n", 2)) return false;

        new_header_len = measuring ? measured_len : conn.send_buf.len();
        constexpr auto last_byte = range_constant<UINT32_MAX - 1>();
        // Only an empty append can start at the maximum buffer endpoint.
        const auto* body_bytes = data + body_start.min(last_byte).index();
        const auto* suffix_bytes = data + request_end.min(last_byte).index();
        if (!append(body_bytes, body.value()) || !append(suffix_bytes, suffix.value()))
            return false;

        if (measuring && (range_int{measured_len}.value() > conn.send_buf.capacity() ||
                          range_int{measured_len}.value() > conn.recv_buf.capacity()))
            return false;
    }
    if (range_int{conn.send_buf.len()}.value() > conn.recv_buf.capacity()) return false;
    conn.reset_request_receive_buffer();
    if (conn.recv_buf.write(conn.send_buf.data(), conn.send_buf.len()) != conn.send_buf.len())
        return false;
    conn.req_header_end = new_header_len;
    conn.req_initial_send_len =
        wrap_seq<RingSeqTag>(range_int{new_header_len}.template to<decltype(conn.req_header_end)>())
            .next(body.to<decltype(conn.req_header_end)>())
            .raw();
    conn.req_size = conn.req_initial_send_len;
    conn.req_keep_alive = true;
    conn.request_policy_id = policy_id;
    conn.request_body_fully_buffered = req.has_content_length;
    conn.request_upload_complete = false;
    scratch_guard.committed = true;
    conn.send_buf.reset();
    return true;
}

// Validate and materialise the first explicit upstream request policy. This runs
// before slot acquisition and before a TCP connect, so unsupported input cannot
// accidentally fall back to transparent forwarding or touch the upstream.
inline bool apply_request_policy(Connection& conn, const sockaddr_in& endpoint, u16 policy_id) {
    if (policy_id == 0) return true;
    if (request_policy_preserves_host(policy_id))
        return apply_preserve_host_lowercase_request_policy(conn, policy_id);
    if (inspect_request_policy_body(conn, policy_id) != RequestPolicyBodyState::Complete)
        return false;

    if (request_policy_trims_sp_preserves_htab(policy_id)) {
        if (!http1_pipeline_request_is_legacy(conn) &&
            !http1_pipeline_successor_materialization_is_stable(conn, policy_id))
            return false;
        if (conn.response_read_deadline_profile !=
                ResponseReadDeadlineProfile::BodylessNonHeadContentLengthZero ||
            !forward_response_buffering_uses_content_length_machinery(
                conn.response_read_deadline_buffering) ||
            conn.response_read_deadline_state == ResponseReadDeadlineState::None ||
            !response_read_timeout_seconds_valid(conn.response_read_deadline_seconds) ||
            conn.req_method != std::to_underlying(LogHttpMethod::Get) ||
            conn.response_read_deadline_route_method != kRouteMethodGet ||
            (http1_pipeline_request_is_legacy(conn) && conn.pipeline_stash_len != 0))
            return false;
    }

    struct ScratchResetGuard {
        Connection& conn;
        bool committed = false;
        ~ScratchResetGuard() {
            if (!committed) conn.send_buf.reset();
        }
    } scratch_guard{conn};

    const u8* data = conn.recv_buf.data();
    const auto len = conn.recv_buf.len();
    const auto total = range_int{len};
    const auto original_request_end =
        range_int{conn.response_read_deadline_upload.raw_total_length};
    const bool coalesced_phase1 =
        conn.response_read_deadline_state == ResponseReadDeadlineState::Validated &&
        conn.response_read_deadline_profile ==
            ResponseReadDeadlineProfile::BodylessNonHeadContentLengthZero &&
        original_request_end != 0 && original_request_end == conn.req_initial_send_len &&
        conn.req_initial_send_len < total.value();
    HttpParser parser;
    ParsedRequest req;
    parser.reset();
    if (parser.parse(data, len, &req) != ParseStatus::Complete || req.header_count > kMaxHeaders)
        return false;

    constexpr auto one = range_constant<1>();
    constexpr auto two = range_constant<2>();
    const auto header = range_int{parser.header_end};
    Http1BufferExtent body;
    if (req.has_content_length && !body.try_set(req.content_length)) return false;
    Http1BufferExtent request_end;
    if (!request_end.try_set_at_most(header + body, total) ||
        (coalesced_phase1 && request_end != original_request_end.value()))
        return false;
    const auto suffix = (total - request_end).max(range_constant<0>());
    const bool retain_tabs = request_policy_trims_sp_preserves_htab(policy_id);
    if (retain_tabs && ((suffix != 0 && !coalesced_phase1) || req.has_content_length ||
                        req.chunked || req.method != HttpMethod::GET))
        return false;

    // The parser validated the space, eight-byte version and CRLF after the raw target.
    Http1BufferExtent method, target, prefix, first_field;
    if (!method.try_set(reinterpret_cast<const u8*>(req.path.ptr) - data) ||
        !target.try_set(req.path.len.value()) || !prefix.try_set_at_most(method + target, header) ||
        !first_field.try_set_at_most(prefix + range_constant<11>(), header - two))
        return false;

    const bool cl_after_host = request_policy_places_content_length_after_host(policy_id);
    Http1BufferExtent send_capacity, recv_capacity;
    if (!send_capacity.try_set(conn.send_buf.capacity()) ||
        !recv_capacity.try_set(conn.recv_buf.capacity()))
        return false;
    const auto capacity = send_capacity.min(recv_capacity);
    // ID3 must check every raw span and both capacities before writing scratch.
    // Use the same serializer for its dry run and for the actual wire bytes.
    auto serialize = [&](bool measure, Http1BufferExtent& written) {
        auto append = [&](const void* bytes, i64 length) {
            Http1BufferExtent size;
            if (!size.try_set(length) || !written.try_set_at_most(written + size, capacity))
                return false;
            return measure || size == conn.send_buf.write(bytes, length);
        };
        auto decimal = [&](i64 value) {
            char digits[kFormatIntegerBufferSize];
            const Str text = format_integer(value, digits);
            return text.len != 0 && append(text.ptr, text.len.value());
        };
        auto content_length = [&]() {
            return append("Content-Length: ", 16) && decimal(body.value()) && append("\r\n", 2);
        };
        if (!append(data, prefix.value()) || !append(" ", 1) ||
            !append(request_policy_version(policy_id), 8) || !append("\r\nHost: ", 8))
            return false;
        // sin_addr is already in wire order, including on little-endian hosts.
        u8 octets[4];
        static_assert(sizeof(endpoint.sin_addr.s_addr) == sizeof(octets));
        __builtin_memcpy(octets, &endpoint.sin_addr.s_addr, sizeof(octets));
        bool first = true;
        for (const auto octet : octets) {
            if ((!first && !append(".", 1)) || !decimal(octet)) return false;
            first = false;
        }
        const auto port = ntohs(endpoint.sin_port);
        if ((port != 80 && (!append(":", 1) || !decimal(port))) || !append("\r\n", 2) ||
            (cl_after_host && req.has_content_length && !content_length()))
            return false;

        auto cursor = first_field.max(two).min(range_constant<UINT32_MAX - 2>());
        range_int<0, __int128_t{kMaxHeaders} + 1> count;
        while (count < req.header_count) {
            range_int<0, kMaxHeaders> slot;
            if (!slot.try_set(count.value()) || !count.try_set((slot + one).value())) return false;
            const auto& field = slot.at(req.headers);
            Http1BufferExtent name, raw;
            if (!name.try_set(field.name.len.value()) || !raw.try_set(field.raw_value.len.value()))
                return false;
            const auto* key = reinterpret_cast<const u8*>(field.name.ptr);
            if (measure) {
                const auto colon = cursor + name;
                const auto start = colon + one;
                const auto cr = start + raw;
                constexpr auto last_byte = range_constant<UINT32_MAX - 1>();
                const auto colon_slot = colon.min(last_byte);
                const auto value_slot = start.min(last_byte);
                if (name == 0 || key != data + cursor.index() ||
                    !cursor.try_set_at_most(cr + two, header - two) ||
                    data[colon_slot.index()] != ':' ||
                    reinterpret_cast<const u8*>(field.raw_value.ptr) != data + value_slot.index() ||
                    data[(cursor - two).index()] != '\r' || data[(cursor - one).index()] != '\n')
                    return false;
            }
            auto named = [&](Str expected) {
                return http_header_name_eq_ci(
                    field.name.ptr, name.value(), expected.ptr, expected.len.value());
            };
            if (named(lit_str("content-length"))) {
                if (!cl_after_host && !content_length()) return false;
                continue;
            }
            if (named(lit_str("host")) || named(lit_str("connection")) ||
                named(lit_str("keep-alive")) || named(lit_str("te")) || named(lit_str("expect")) ||
                named(lit_str("upgrade")) || named(lit_str("transfer-encoding")))
                continue;

            Str value = field.value;
            if (retain_tabs) {
                Http1BufferExtent begin;
                auto end = raw;
                const char* p = field.raw_value.ptr;
                range_int<0, UINT32_MAX> slot;
                const auto last = end - one;
                while (slot.try_set_at_most(begin, last) && p[slot.index()] == ' ')
                    begin = (slot + one).min(end);
                while (end > begin.value()) {
                    const auto previous = end.max(one) - one;
                    if (p[previous.index()] != ' ') break;
                    end = previous;
                }
                const auto length = (end - begin).max(range_constant<0>());
                range_int<0, UINT32_MAX> origin;
                value = origin.try_set(begin.value()) ? Str{p + origin.index(), length}
                                                      : Str{p + begin.index(), 0};
            }
            if (!append(key, name.value()) || !append(": ", 2) ||
                !append(value.ptr, value.len.value()) || !append("\r\n", 2))
                return false;
        }
        return (!measure || cursor + two == header.value()) && append("\r\n", 2);
    };

    Http1BufferExtent measured, new_header, initial, output;
    if (retain_tabs && !serialize(true, measured)) return false;
    conn.send_buf.reset();
    if (!serialize(false, new_header) || (retain_tabs && measured != new_header.value()) ||
        !initial.try_set_at_most(new_header + body, capacity) ||
        !output.try_set_at_most(initial + suffix, capacity))
        return false;
    const auto tail = (total - header).max(range_constant<0>());
    constexpr auto last_byte = range_constant<UINT32_MAX - 1>();
    const auto* tail_bytes = data + header.min(last_byte).index();
    if (tail != conn.send_buf.write(tail_bytes, tail.value()) || output != conn.send_buf.len())
        return false;
    if (coalesced_phase1) {
        // The coalesced window has an admitted nonempty suffix on both sides.
        const auto send_start = initial.min(last_byte);
        const auto recv_start = request_end.min(last_byte);
        if (__builtin_memcmp(conn.send_buf.data() + send_start.index(),
                             data + recv_start.index(),
                             suffix.to_u64()) != 0)
            return false;
    }
    conn.reset_request_receive_buffer();
    if (output != conn.recv_buf.write(conn.send_buf.data(), output.value())) return false;
    conn.req_header_end = new_header.to<decltype(conn.req_header_end)>();
    conn.req_initial_send_len = initial.value();
    conn.req_size = conn.req_initial_send_len;
    conn.req_keep_alive = true;
    conn.request_policy_id = policy_id;
    conn.request_body_fully_buffered = req.has_content_length;
    conn.request_upload_complete = false;
    // The rewritten request is now owned transactionally by recv_buf.  The
    // send buffer was only materialization scratch; retry snapshots, response
    // mutation snapshots, and pipeline stashes establish their own explicit
    // ownership later and must not inherit these obsolete bytes.
    scratch_guard.committed = true;
    conn.send_buf.reset();
    return true;
}

template <typename Loop>
inline void reject_request_policy(Loop* loop, Connection& conn) {
    release_upstream_slot(loop, conn);
    if (conn.response_read_deadline_state != ResponseReadDeadlineState::None) {
        loop->close_conn(conn);
        return;
    }
    conn.resp_status = 400;
    format_static_response(conn, 400, /*keep_alive=*/false, http1_request_is_head(conn));
    conn.keep_alive = false;
    conn.transition_to_sending(&on_response_sent<Loop>);
    send_terminal_response(loop, conn);
}

template <typename Loop>
inline void reject_response_policy(Loop* loop, Connection& conn) {
    release_upstream_slot(loop, conn);
    if (conn.response_read_deadline_state != ResponseReadDeadlineState::None) {
        loop->close_conn(conn);
        return;
    }
    conn.resp_status = 400;
    format_static_response(conn, 400, /*keep_alive=*/false, http1_request_is_head(conn));
    conn.keep_alive = false;
    conn.transition_to_sending(&on_response_sent<Loop>);
    send_terminal_response(loop, conn);
}

// Keep a snapshotted request prefix pinned while pipeline_stash appends later
// downstream bytes. This is also required for streamed request bodies: their
// final chunk can contain the beginning of the next pipelined request.
inline void reserve_response_mutation_snapshot(Connection& conn) {
    if (conn.response_mutations_snapshotted && conn.retry_req_send_len == 0)
        conn.retry_req_send_len = conn.send_buf.len();
}

// A response byte is in hand, so the request will not be replayed: drop the
// reused-upstream retry copy from send_buf. An idle connection must have an empty
// send_buf: the neutrality check shared by every route that selects its forward or
// local response after canonical route selection (deadline-owned forwards, guarded
// redirects, request-framing routes; io_uring and epoll) closes the connection
// otherwise. Kept: a pipelined stash (retry_req_send_len is then its offset;
// pipeline recovery restores the stash and resets send_buf) and response-mutation
// values (needed until the response headers are built). Completion-time release
// (drop_response_mutation_snapshot, or on_response_sent / pipeline recovery) is what
// guarantees the invariant; this is the early release for the common case.
inline void drop_request_retry_snapshot(Connection& conn) {
    if (conn.pipeline_stash_len != 0) return;
    if (conn.retry_req_send_len != 0 && !conn.response_mutations_snapshotted) conn.send_buf.reset();
    conn.retry_req_send_len = 0;
}

// The proxied exchange is complete, so the response-mutation snapshot is dead.
// A pipelined stash still owns send_buf until pipeline recovery; recovery reads
// send_buf.data() + retry_req_send_len, so the length must keep covering it.
inline void drop_response_mutation_snapshot(Connection& conn) {
    if (conn.pipeline_stash_len == 0) conn.send_buf.reset();
}

template <typename Loop>
void on_upstream_connected(void* lp, Connection& conn, IoEvent ev) {
    auto* loop = static_cast<Loop*>(lp);

    if (conn.connect_timeout_episode != 0 && ev.type == IoEventType::UpstreamConnect &&
        ev.upstream_episode == conn.connect_timeout_episode &&
        ev.upstream_episode == conn.upstream_episode) {
        conn.connect_timeout_episode = 0;
        if constexpr (requires { loop->timer.refresh(&conn, loop->upstream_timeout); })
            loop->timer.refresh(&conn, loop->upstream_timeout);
    }

    // io_uring accounts a terminal Connect CQE before dispatching this callback.
    // A validated response-read owner needs the pinned configured default-502
    // path, including strict event/episode validation and an old-episode
    // tombstone.  Run it before passive-health accounting; malformed current
    // owner records fail closed without changing health or publishing bytes.
    if (conn.response_read_deadline_state == ResponseReadDeadlineState::Validated &&
        ev.result < 0) {
        respond_validated_connect_completion_failure(loop, conn, ev);
        return;
    }

    // Stale same-batch UpstreamSend guard (epoll). A dead reused upstream fd with a
    // partial send parked on EPOLLOUT can surface BOTH an UpstreamRecv EOF and an
    // UpstreamSend completion in ONE EpollBackend::wait() batch. The EOF dispatches
    // first and runs retry_reused_upstream, which closes the fd, clears
    // upstream_send_state, and swaps this slot to on_upstream_connected — but the
    // UpstreamSend was already emitted into that batch and dispatches AFTER, landing
    // in this (now-swapped) slot (UpstreamSend + UpstreamConnect share on_upstream_send).
    // on_upstream_connected only ever handles connect results — a request send is
    // submitted only AFTER the slot moves on to on_upstream_request_sent — so any
    // UpstreamSend reaching here is that stale pre-retry completion for the old fd.
    // Drop it. The real connect for the fresh fd arrives as an UpstreamConnect in a
    // later batch (EINPROGRESS) or via pending_completions (immediate connect), so a
    // genuine connect result is never swallowed.
    if (ev.type == IoEventType::UpstreamSend) return;

    // A paired strict HEAD connect failure owns the downstream response after
    // abandoning and clearing the upstream episode.  Ignore only a late
    // connect event from that fully-cleared episode; fresh connects still have
    // a live fd or callback slot, and other protocols do not set this mode.
    if (ev.type == IoEventType::UpstreamConnect && conn.failure_policy_suppress_body &&
        conn.upstream_abandoned && conn.upstream_fd < 0 && conn.on_upstream_recv == nullptr &&
        conn.on_upstream_send == nullptr)
        return;

    if (ev.result < 0) {
        // Connect failed (e.g. ECONNREFUSED). Record the failure against this
        // backend (passive health → ejection past the threshold), then try the
        // next backend within the retry budget; only answer 502 once all
        // candidates are exhausted.
        record_passive_connect_result(loop, conn.request_config.config_ptr(), conn, ev.result);
        if (conn.response_read_deadline_state == ResponseReadDeadlineState::Validated) {
            loop->close_conn(conn);
            return;
        }
        if (try_connect_next_backend(loop, conn)) return;
        respond_upstream_connect_failure(loop, conn, /*fresh_connect_failure=*/true);
        return;
    }

    // A depth-1 strict successor must still own the exact generation, selected
    // policy/upstream identity, current Connect event, and one of the two
    // legitimate downstream Recv shapes.  An entirely neutral deadline owner
    // is an ordinary proxy request even when pipeline admission published a
    // generation token; bypass only that exact state so a half-activated or
    // forged strict owner still fails closed.  Revalidate before passive-health
    // success, upstream-buffer allocation, callback replacement, or origin
    // request bytes.
    if (!conn.response_read_deadline_owner_is_neutral() &&
        (conn.response_read_deadline_state != ResponseReadDeadlineState::Validated ||
         !conn.response_read_deadline_connected_auxiliary_owners_are_neutral() ||
         !http1_pipeline_request_generation_connected_is_stable(
             loop, conn, ev, &on_upstream_connected<Loop>))) {
        loop->close_conn(conn);
        return;
    }

    // A fresh TCP connect succeeded — clear this backend's passive-health record.
    // Reused pooled sockets only prove health once they return a response.
    if (!conn.upstream_reused) {
        record_passive_connect_result(loop, conn.request_config.config_ptr(), conn, 0);
    }

    if (conn.req_malformed) {
        loop->close_conn(conn);
        return;
    }

    if (!loop->alloc_upstream_buf(conn)) {
        loop->close_conn(conn);
        return;
    }

    conn.state = ConnState::Proxying;
    // forward(set_path:) and forward(set_header:) mutate recv_buf in place. On
    // retry replay the request bytes live in send_buf, while recv_buf may already
    // hold the next pipelined request, so only rewrite the initial forward buffer.
    if (conn.retry_req_send_len == 0) {
        const bool mutations_snapshotted =
            conn.snapshot_response_mutations_before_request_rewrite();
        const bool path_rewritten = mutations_snapshotted && rewrite_request_line_path(conn);
        // forward(set_header:) — inject/replace request header lines (no-op unless
        // overrides were recorded). After the path rewrite so it reads the updated
        // req_header_end. Fail closed (500) if a configured override can't be applied
        // (oversized / no headroom) rather than forwarding the request with a
        // security-sensitive header silently dropped.
        if (!path_rewritten || !apply_request_header_overrides(conn)) {
            if (conn.failure_policy_suppress_body) {
                loop->close_conn(conn);
                return;
            }
            // The upstream connected but no request will be sent. Release it now so a
            // client that stalls reading the 500 can't pin an idle upstream fd /
            // concurrency slot until keepalive/timeout (close_conn would otherwise only
            // reap it once the downstream connection finally goes away).
            detach_upstream_close(loop, conn);
            release_upstream_slot(loop, conn);
            static const char k500[] =
                "HTTP/1.1 500 Internal Server Error\r\n"
                "Content-Length: 21\r\n"
                "Connection: close\r\n"
                "\r\n"
                "Internal Server Error";
            conn.send_buf.reset();
            if (http1_request_is_head(conn)) {
                format_static_response(conn, 500, /*keep_alive=*/false, /*headers_only=*/true);
            } else {
                conn.send_buf.append_up_to_capacity(reinterpret_cast<const u8*>(k500),
                                                    sizeof(k500) - 1);
            }
            conn.keep_alive = false;
            conn.resp_status = kStatusInternalServerError;
            conn.transition_to_sending(&on_response_sent<Loop>);
            send_terminal_response(loop, conn);
            return;
        }
    }
#if RUT_ENABLE_WEBSOCKET
    // The gateway negotiates its client role independently of the downstream.
    // A retry snapshot already contains this canonical offer.
    if (conn.is_ws_terminate_route && conn.req_wants_upgrade && conn.retry_req_send_len == 0) {
        const auto kOldHeader = range_int{conn.req_header_end};
        const auto kOldTotal = range_int{conn.recv_buf.len()};
        const i64 kNewHeader = ws_rewrite_extensions(conn.recv_slice.data(),
                                                     kOldHeader.value(),
                                                     kOldTotal.value(),
                                                     conn.recv_buf.capacity(),
                                                     kWsDeflateOffer);
        range_int<0, __int128_t{UINT32_MAX} + 1> header_end;
        if (!kNewHeader || !header_end.try_set(kNewHeader)) {
            loop->close_conn(conn);
            return;
        }
        if (conn.req_initial_send_len >= kOldHeader) {
            range_int<0, __int128_t{UINT32_MAX} + 1> bounded_initial;
            if (!bounded_initial.try_set(conn.req_initial_send_len)) {
                loop->close_conn(conn);
                return;
            }
            const auto next = bounded_initial - kOldHeader + header_end;
            if (!next.to(&conn.req_initial_send_len)) {
                loop->close_conn(conn);
                return;
            }
        }
        conn.recv_buf.set_len((kOldTotal - kOldHeader + header_end).value());
        conn.req_header_end = header_end.to<decltype(conn.req_header_end)>();
    }
#endif
    // Pick the request source. A retried fresh connect (after a reused socket died
    // post-send) has retry_req_send_len > 0: recv_buf was reset at request-sent, so
    // replay the snapshot stashed in send_buf. Otherwise this is the initial connect
    // and recv_buf still holds the request.
    const u8* req_src;
    u32 req_send_len;
    if (conn.retry_req_send_len > 0) {
        req_src = conn.send_buf.data();
        req_send_len = conn.retry_req_send_len;
    } else {
        if (conn.req_initial_send_len < 0) {
            loop->close_conn(conn);
            return;
        }
        req_src = conn.recv_buf.data();
        const auto initial = range_int{conn.req_initial_send_len}.max(range_constant<0>());
        const auto available = range_int{conn.recv_buf.len()};
        req_send_len = conn.req_initial_send_len > 0
                           ? initial.min(available).to<decltype(req_send_len)>()
                           : conn.recv_buf.len();
    }
    if (response_read_deadline_profile_is_fixed_upload(conn.response_read_deadline_profile)) {
        auto& proof = conn.response_read_deadline_upload;
        proof.upload_episode = conn.upstream_episode;
        if (conn.response_read_deadline_state != ResponseReadDeadlineState::Validated ||
            !valid_upstream_episode(proof.upload_episode) || conn.upstream_reused ||
            conn.upstream_attempts != 1 || conn.upstream_recv_buf.len() != 0 ||
            conn.upstream_recv_armed || conn.request_upload_complete ||
            req_src != conn.recv_buf.data() || req_send_len != proof.expected_upload_length ||
            req_send_len != conn.recv_buf.len() ||
            !response_read_deadline_fixed_upload_materialization_is_stable(
                conn, proof, /*require_upload_complete=*/false)) {
            loop->close_conn(conn);
            return;
        }
    } else if (conn.response_read_deadline_state == ResponseReadDeadlineState::Validated &&
               conn.response_read_deadline_profile ==
                   ResponseReadDeadlineProfile::BodylessNonHeadContentLengthZero &&
               conn.response_read_deadline_upload.raw_total_length != 0) {
        auto& proof = conn.response_read_deadline_upload;
        proof.upload_episode = conn.upstream_episode;
        if (!response_read_deadline_upstream_reuse_is_stable(conn) || conn.upstream_attempts != 1 ||
            conn.upstream_recv_buf.len() != 0 || conn.upstream_recv_armed ||
            conn.request_upload_complete || req_src != conn.recv_buf.data() ||
            req_send_len != proof.expected_upload_length ||
            range_int{req_send_len}.value() != conn.req_initial_send_len ||
            req_send_len > conn.recv_buf.len() ||
            !response_read_deadline_coalesced_get_phase1_proof_is_stable(conn, proof)) {
            loop->close_conn(conn);
            return;
        }
    } else if (conn.response_read_deadline_state == ResponseReadDeadlineState::Validated &&
               http1_pipeline_request_is_current_successor(conn)) {
        auto& proof = conn.response_read_deadline_upload;
        proof.upload_episode = conn.upstream_episode;
        if (conn.upstream_reused || conn.upstream_attempts != 1 ||
            conn.upstream_recv_buf.len() != 0 || conn.upstream_recv_armed ||
            conn.request_upload_complete || req_src != conn.recv_buf.data() ||
            req_send_len != proof.expected_upload_length ||
            range_int{req_send_len}.value() != conn.req_initial_send_len ||
            req_send_len != conn.recv_buf.len() ||
            !http1_pipeline_request_generation_upload_active_is_stable(
                conn,
                proof,
                conn.response_read_deadline_profile,
                conn.response_read_deadline_buffering,
                conn.response_read_deadline_method,
                conn.response_read_deadline_route_method)) {
            loop->close_conn(conn);
            return;
        }
    }
    conn.set_slots(nullptr,
                   nullptr,
                   &on_early_upstream_recvd_send_inflight<Loop>,
                   &on_upstream_request_sent<Loop>);
    if (!loop->submit_send_upstream(conn, req_src, req_send_len)) {
        IoEvent synth = {
            conn.id, -EIO, 0, 0, IoEventType::UpstreamSend, 0, 0, conn.upstream_episode};
        on_upstream_request_sent<Loop>(lp, conn, synth);
    }
}

// Continue the streamed request body after recv_buf[0, sent) went upstream.
//
// On io_uring the downstream multishot recv keeps delivering while the upstream
// connect/send is in flight (no recv slot is set), and wait() has already
// appended those CQEs to recv_buf behind the part being sent. They are request
// stream bytes: drop only the sent prefix, never the whole buffer, and forward
// what is already buffered as the next chunk instead of waiting for a recv that
// the still-armed multishot will never re-deliver. epoll/kqueue read only when a
// recv is submitted, so there the buffer is empty here and this is a plain re-arm.
//
// Limit (stopgap, see respond_request_body_overflow): this only recovers bytes that
// wait() managed to copy into the 16 KiB recv_buf. A body arriving faster than the
// upstream send drains it overflows and the client gets 413; one-write bodies above
// ~16 KiB and paced uploads to a slow origin hit this. Lossless streaming (a
// parked-CQE FIFO in wait()) is a follow-up.
template <typename Loop>
void continue_request_body(Loop* loop, Connection& conn, i64 sent) {
    conn.consume_request_receive_buffer(sent);
    conn.set_slots(&on_request_body_recvd<Loop>, nullptr, &on_early_upstream_recvd<Loop>, nullptr);
    const bool tls_overflow_pending = conn.tls_recv_overflow_prefix_len != 0;
    if (tls_overflow_pending) {
        // The overflow CQE already copied a valid ciphertext prefix into
        // tls_in_buf.  Decrypt it under the newly installed body callback
        // before deciding whether the lost tail was a successor.  Keep the
        // cancelled multishot recv out of the way until that decision is made.
        const i32 callback_fd = conn.fd;
        const u32 callback_handler_generation = conn.handler_gen;
        const u32 callback_send_owner_generation = conn.tls_send_owner_generation;
        if constexpr (requires { conn.tls_pending_on_recv; })
            conn.tls_pending_on_recv = &on_request_body_recvd<Loop>;
        if (conn.tls_recv_overflow_prefix_size() > conn.tls_in_buf.len()) {
            conn.tls_recv_overflow_prefix_len = 0;
            loop->close_conn(conn);
            return;
        }
        if (conn.tls_recv_overflow_prefix_size() < conn.tls_in_buf.len())
            conn.tls_in_buf.set_len(conn.tls_recv_overflow_prefix_size());
        bool tls_input_processed = true;
        if constexpr (requires { loop->process_buffered_tls_input(conn); }) {
            tls_input_processed = loop->process_buffered_tls_input(conn);
        }
        if (!tls_input_processed) {
            if (conn.tls_out_inflight) {
                if constexpr (requires(Loop* candidate, Connection& c) {
                                  candidate->tls_ciphertext_send_is_current(c);
                              }) {
                    if (loop->tls_ciphertext_send_is_current(conn) &&
                        conn.tls_send_owner_generation == callback_send_owner_generation) {
                        conn.set_tls_recv_overflow_prefix_size(conn.tls_in_buf.len());
                        conn.set_tls_recv_overflow_resume_pending(true);
                        if (!pause_recv_for_lossy_request_successor(loop, conn))
                            loop->close_conn(conn);
                        return;
                    }
                }
            }
            conn.set_tls_recv_overflow_resume_pending(false);
            conn.tls_recv_overflow_prefix_len = 0;
            loop->close_conn(conn);
            return;
        }
        if (conn.tls_out_inflight) {
            if constexpr (requires(Loop* candidate, Connection& c) {
                              candidate->tls_ciphertext_send_is_current(c);
                          }) {
                if (loop->tls_ciphertext_send_is_current(conn) &&
                    conn.tls_send_owner_generation == callback_send_owner_generation) {
                    conn.set_tls_recv_overflow_prefix_size(conn.tls_in_buf.len());
                    conn.set_tls_recv_overflow_resume_pending(true);
                    if (!pause_recv_for_lossy_request_successor(loop, conn)) loop->close_conn(conn);
                    return;
                }
            }
            conn.set_tls_recv_overflow_resume_pending(false);
            conn.tls_recv_overflow_prefix_len = 0;
            loop->close_conn(conn);
            return;
        }
        if (!conn.tls_active || conn.fd != callback_fd ||
            conn.handler_gen != callback_handler_generation ||
            conn.tls_send_owner_generation != callback_send_owner_generation)
            return;
        // The remaining bytes are the tail of the record whose suffix the
        // backend dropped.  They cannot be replayed after -ENOBUFS; discard
        // that incomplete record before classifying the now-updated body.
        if (conn.tls_in_buf.len() != 0) conn.tls_in_buf.reset();
        conn.recv_paused_for_send = true;
        conn.recv_pause_rearm_pending = false;
        conn.set_tls_recv_overflow_resume_pending(false);
        conn.tls_recv_overflow_prefix_len = 0;
        respond_request_body_overflow<Loop>(loop, conn);
        return;
    }
    // The recv was paused (handle_unhandled_recv) because recv_buf ran low on room
    // while the send drained it; the space is back, let the client send again.
    if (conn.recv_paused_for_send && conn.recv_buf.write_avail() >= kRequestBodyRecvHeadroom)
        conn.recv_paused_for_send = false;
    const u32 kBuffered = conn.recv_buf.len();
    if (!loop->submit_recv(conn)) {
        loop->close_conn(conn);
        return;
    }
    if (!loop->submit_recv_upstream(conn)) {
        loop->close_conn(conn);
        return;
    }
    if (kBuffered > 0) {
        IoEvent synth = {
            conn.id, detail::checked_io_result(kBuffered), 0, 0, IoEventType::Recv, 0, 0, 0};
        on_request_body_recvd<Loop>(loop, conn, synth);
        return;
    }
    if constexpr (requires { loop->process_buffered_tls_input(conn); }) {
        // io_uring TLS: ciphertext that arrived while no recv slot was set waits in
        // tls_in_buf and no further CQE is guaranteed to drive it.
        loop->process_buffered_tls_input(conn);
    }
}

template <typename Loop>
void on_upstream_request_sent(void* lp, Connection& conn, IoEvent ev) {
    auto* loop = static_cast<Loop*>(lp);
    // Discard only the successor known to have been damaged by a lossy recv
    // CQE, before strict upload validation or request classification runs.
    const bool lossy_current_request_complete =
        !conn.req_body_abandoned &&
        (conn.req_body_mode == BodyMode::None ||
         (conn.req_body_mode == BodyMode::ContentLength && conn.req_body_remaining == 0) ||
         (conn.req_body_mode == BodyMode::Chunked &&
          conn.req_chunk_parser.state == ChunkedParser::State::Complete));
    if (conn.req_body_lossy_successor && lossy_current_request_complete &&
        conn.retry_req_send_len == 0 && conn.req_initial_send_len >= 0 &&
        conn.req_initial_send_len <= range_int{conn.recv_buf.len()}.value())
        conn.recv_buf.set_len(conn.req_initial_send_len);
    const bool fixed_upload =
        conn.response_read_deadline_state == ResponseReadDeadlineState::Validated &&
        response_read_deadline_profile_is_fixed_upload(conn.response_read_deadline_profile);
    const bool materialized_get =
        conn.response_read_deadline_state == ResponseReadDeadlineState::Validated &&
        conn.response_read_deadline_profile ==
            ResponseReadDeadlineProfile::BodylessNonHeadContentLengthZero &&
        conn.response_read_deadline_upload.raw_total_length != 0;
    // Classify while request 1 is still materialized in recv_buf.  After
    // pipeline_stash/reset these lengths describe different ownership domains.
    const bool exact_get =
        materialized_get && range_int{conn.recv_buf.len()}.value() == conn.req_initial_send_len;
    const bool coalesced_get =
        materialized_get && range_int{conn.recv_buf.len()}.value() > conn.req_initial_send_len;
    const bool invalid_materialized_get =
        materialized_get && range_int{conn.recv_buf.len()}.value() < conn.req_initial_send_len;
    const bool pipeline_successor =
        conn.response_read_deadline_state == ResponseReadDeadlineState::Validated &&
        http1_pipeline_request_is_current_successor(conn);
    if (invalid_materialized_get) {
        conn.upstream_request_incomplete = true;
        loop->close_conn(conn);
        return;
    }
    if (fixed_upload || materialized_get || pipeline_successor) {
        const auto& proof = conn.response_read_deadline_upload;
        bool send_owner_stable = false;
        if constexpr (requires(Loop* candidate) { candidate->backend.upstream_send_state[0]; }) {
            const auto& send = loop->backend.upstream_send_state[conn.id];
            send_owner_stable = send_source_matches(send, conn.recv_buf.data()) &&
                                send.fd == conn.upstream_fd &&
                                send.offset == proof.expected_upload_length &&
                                send.remaining == 0 && send.type == IoEventType::UpstreamSend &&
                                send.upstream_episode == proof.upload_episode;
        }
        if (ev.type != IoEventType::UpstreamSend || ev.aux != 0 || ev.more != 0 ||
            ev.upstream_episode != proof.upload_episode ||
            range_int{ev.result}.value() != range_int{proof.expected_upload_length}.value() ||
            !send_owner_stable || conn.upstream_send_armed ||
            conn.on_upstream_send != &on_upstream_request_sent<Loop> ||
            conn.request_upload_complete || conn.upstream_recv_buf.len() != 0 ||
            conn.upstream_recv_armed ||
            (fixed_upload ? !response_read_deadline_fixed_upload_materialization_is_stable(
                                conn, proof, /*require_upload_complete=*/false)
             : materialized_get
                 ? !response_read_deadline_coalesced_get_phase1_proof_is_stable(conn, proof)
                 : !http1_pipeline_request_generation_upload_active_is_stable(
                       conn,
                       proof,
                       conn.response_read_deadline_profile,
                       conn.response_read_deadline_buffering,
                       conn.response_read_deadline_method,
                       conn.response_read_deadline_route_method))) {
            conn.upstream_request_incomplete = true;
            loop->close_conn(conn);
            return;
        }
    }

    if (ev.result < 0) {
        // The request forward failed mid-write: the backend never received the
        // complete request. If an early response was buffered (below) and the
        // socket gets considered for pooling, this marks the upload as not
        // delivered so proxy_upstream_reusable refuses it. A successful retry
        // clears it again (the fresh attempt re-sends from scratch).
        conn.upstream_request_incomplete = true;
        conn.request_upload_complete = false;
        // The initial request snapshot may still have a zero-length reservation:
        // on the successful path that reservation is normally established below,
        // after the send completes. Every early-response recovery branch calls
        // prepare_early_response_state, which can pipeline-stash and reset send_buf,
        // so pin the snapshot prefix before entering any of those branches.
        reserve_response_mutation_snapshot(conn);
        if (conn.upstream_recv_buf.len() > 0) {
            prepare_early_response_state(conn);
            conn.set_slots(nullptr, nullptr, &on_upstream_response<Loop>, nullptr);
            IoEvent synth = {conn.id,
                             detail::checked_io_result(conn.upstream_recv_buf.len()),
                             0,
                             0,
                             IoEventType::UpstreamRecv,
                             0,
                             0,
                             conn.upstream_episode};
            on_upstream_response<Loop>(lp, conn, synth);
            return;
        }
        if (conn.upstream_recv_armed) {
            prepare_early_response_state(conn);
            conn.set_slots(nullptr, nullptr, &on_upstream_response<Loop>, nullptr);
            loop->submit_recv_upstream(conn);
            return;
        }
        if (conn.upstream_fd >= 0 && !conn.h1_tls_upstream) {
            const auto kAvail = range_int{conn.upstream_recv_buf.write_avail()};
            if (kAvail.value() > 0) {
                ssize_t nr;
                do {
                    nr = recv(
                        conn.upstream_fd, conn.upstream_recv_buf.write_ptr(), kAvail.to_u64(), 0);
                } while (nr < 0 && errno == EINTR);
                if (nr > 0) {
                    conn.upstream_recv_buf.commit(nr);
                    prepare_early_response_state(conn);
                    conn.set_slots(nullptr, nullptr, &on_upstream_response<Loop>, nullptr);
                    IoEvent synth = {conn.id,
                                     detail::checked_io_result(nr),
                                     0,
                                     0,
                                     IoEventType::UpstreamRecv,
                                     0,
                                     0,
                                     conn.upstream_episode};
                    on_upstream_response<Loop>(lp, conn, synth);
                    return;
                }
            }
        }
        // No early upstream response was buffered or recoverable. A reused pooled
        // socket the backend reset before responding can retry on a fresh connect
        // (idempotent only) — checked here, after every early-response path, so a
        // buffered/in-flight response is never dropped in favor of a retry.
        if (retry_reused_upstream(loop, conn)) return;
        loop->close_conn(conn);
        return;
    }

    const bool kMoreReqBody =
        (conn.req_body_mode == BodyMode::ContentLength && conn.req_body_remaining > 0) ||
        (conn.req_body_mode == BodyMode::Chunked &&
         conn.req_chunk_parser.state != ChunkedParser::State::Complete);
    // Normal forwarding snapshots in on_upstream_connected, before overrides.
    // Keep this fallback for callers that submit an already-prepared request
    // directly (and fail closed if their request-backed values cannot be pinned).
    if (!conn.snapshot_response_mutations_before_request_rewrite()) {
        loop->close_conn(conn);
        return;
    }
    const bool response_mutation_snapshot = conn.response_mutations_snapshotted;
    if (kMoreReqBody) {
        // Body streaming begins here: the sent prefix is dropped from recv_buf and
        // the rest is refilled with body chunks, so the original headers+body are
        // no longer replayable. Mark it so request_fully_resendable refuses any
        // later reused-socket retry.
        conn.req_body_streamed = true;
        conn.request_upload_complete = false;
        reserve_response_mutation_snapshot(conn);
        // The sent prefix is always recv_buf[0, req_initial_send_len): an incomplete body
        // is never replayed from send_buf (request_body_replayable refuses it), and the
        // reserve above may itself set retry_req_send_len for the mutation snapshot,
        // which says nothing about how much of recv_buf went upstream.
        continue_request_body<Loop>(loop, conn, conn.req_initial_send_len);
        return;
    }

    // This callback represents completion of the entire initial upstream send
    // (header plus any already-buffered fixed body). Do not infer this from
    // req_body_remaining: that counter is advanced before asynchronous writes.
    conn.request_upload_complete = true;
    if (conn.response_read_deadline_state == ResponseReadDeadlineState::Validated &&
        ((conn.response_read_deadline_profile == ResponseReadDeadlineProfile::HeaderOnlyHead &&
          (conn.response_read_deadline_upload.downstream_close ||
           header_only_head_keep_alive_precise_candidate(conn))) ||
         (conn.response_read_deadline_profile ==
              ResponseReadDeadlineProfile::BodylessNonHeadContentLengthZero &&
          forward_response_buffering_uses_content_length_machinery(
              conn.response_read_deadline_buffering) &&
          conn.req_method == std::to_underlying(LogHttpMethod::Get) &&
          conn.response_read_deadline_route_method == kRouteMethodGet &&
          conn.response_read_deadline_upload.raw_header_end != 0 &&
          conn.response_read_deadline_upload.raw_content_length == 0 &&
          conn.response_read_deadline_upload.raw_total_length ==
              conn.response_read_deadline_upload.raw_header_end &&
          !conn.response_read_deadline_upload.downstream_close)) &&
        conn.pipeline_depth == 0 && conn.http1_pipeline_request_generation == 0)
        conn.response_read_deadline_upload.upload_episode = conn.upstream_episode;

    // FRESH (non-retry) send path: recv_buf still holds exactly the just-sent request
    // (plus any pipelined surplus after it). Stash that surplus, optionally snapshot
    // the request for a reused-socket retry, then release recv_buf.
    //
    // RETRY path (retry_req_send_len > 0): the request was just replayed from the
    // send_buf snapshot, so recv_buf did NOT hold it — recv_buf was empty when the
    // retry began. Any bytes in recv_buf now are the next request(s) the client
    // PIPELINED during the in-flight fresh connect/send, sitting at offset 0 (a clean
    // request boundary).
    // Running pipeline_stash here would mis-slice them at req_initial_send_len (the
    // ORIGINAL request's length, not a boundary in this buffer), and recv_buf.reset()
    // would drop them. So on the retry path we do NEITHER and preserve recv_buf intact:
    // pipeline_stash_len is already 0 (a snapshot is taken only when the original send
    // had no pipelined surplus), so the completion path dispatches recv_buf as the next
    // request (Case C: stash_len==0 && recv_buf.len()>0). This matches on_upstream_-
    // response's "recv_buf is NOT touched here" handling once a response byte arrives.
    if (conn.retry_req_send_len == 0) {
        // Snapshot the request for a reused pooled socket so the rare post-send dead-
        // socket case (origin FIN landing just after take_idle's MSG_PEEK probe) can
        // replay it on a fresh connect even after recv_buf is reset below. Do this
        // BEFORE pipeline_stash: when the client sent GET1+GET2 in the same read,
        // pipeline_stash needs send_buf for GET2, so send_buf is laid out as:
        //   [0, retry_req_send_len)                         retry copy of GET1
        //   [retry_req_send_len, + pipeline_stash_len)       pipelined suffix
        // Guarded on upstream_reused so a fresh non-reused connect doesn't re-copy.
        if (response_mutation_snapshot) {
            reserve_response_mutation_snapshot(conn);
        } else if (conn.upstream_reused &&
                   conn.response_read_deadline_state == ResponseReadDeadlineState::None &&
                   request_resendable_from_recv_buf(conn) &&
                   range_int{conn.recv_buf.len()}.value() <= conn.send_buf.capacity()) {
            const i64 initial_len = conn.req_initial_send_len;
            decltype(conn.retry_req_send_len) saved_initial_len;
            if (!range_int{initial_len}.to(&saved_initial_len)) {
                loop->close_conn(conn);
                return;
            }
            conn.send_buf.reset();
            conn.send_buf.append_up_to_capacity(conn.recv_buf.data(), initial_len);
            conn.retry_req_send_len = saved_initial_len;
            conn.retry_req_snapshot_replayable = true;
        }
        if (!pipeline_stash(conn)) {
            loop->close_conn(conn);
            return;
        }
        // recv_buf is released: pipelined downstream bytes read during the upstream wait
        // then land at offset 0 and flow through pipeline_recover, and the just-sent
        // request can never leak into the next request's parse.
        conn.reset_request_receive_buffer();
        if (coalesced_get && !response_read_deadline_coalesced_get_phase1_stash_is_stable(
                                 conn, conn.response_read_deadline_upload)) {
            loop->close_conn(conn);
            return;
        }
        if (exact_get && conn.pipeline_stash_len != 0) {
            loop->close_conn(conn);
            return;
        }
    }
    conn.upstream_start_us = monotonic_us();
    if (conn.protocol == ConnProtocol::Http11 && conn.request_config.config_ptr() &&
        conn.upstream_idx < conn.request_config.config_ptr()->upstream_count &&
        conn.request_config.config_ptr()
                ->upstreams[conn.upstream_idx]
                .response_header_timeout_seconds != 0 &&
        conn.response_read_deadline_state == ResponseReadDeadlineState::None &&
        conn.response_policy_id == 0 && conn.failure_policy_id == 0 &&
        conn.timeout_failure_policy_id == 0 && !conn.req_upgrade_is_websocket &&
        !conn.is_ws_terminate_route && !conn.req_body_streamed && conn.pipeline_stash_len == 0 &&
        conn.recv_buf.len() == 0) {
        conn.response_header_timeout_armed = true;
        loop->timer.refresh(&conn,
                            conn.request_config.config_ptr()
                                ->upstreams[conn.upstream_idx]
                                .response_header_timeout_seconds);
    }
    conn.set_slots(nullptr, nullptr, &on_upstream_response<Loop>, nullptr);
    if (conn.response_read_deadline_state == ResponseReadDeadlineState::Validated) {
        if (conn.upstream_recv_buf.len() != 0) {
            loop->close_conn(conn);
            return;
        }
        if constexpr (requires(Loop* candidate, Connection& c) {
                          candidate->arm_first_response_read_deadline(c);
                      }) {
            if (!loop->arm_first_response_read_deadline(conn)) loop->close_conn(conn);
        } else {
            loop->close_conn(conn);
        }
        return;
    }
    if (conn.upstream_recv_buf.len() > 0) {
        IoEvent synth = {conn.id,
                         detail::checked_io_result(conn.upstream_recv_buf.len()),
                         0,
                         0,
                         IoEventType::UpstreamRecv,
                         0,
                         0,
                         conn.upstream_episode};
        on_upstream_response<Loop>(lp, conn, synth);
    } else {
        if (!loop->submit_recv_upstream(conn)) loop->close_conn(conn);
    }
}

// === HTTP/2 reverse proxy (buffered, one stream at a time) ===
//
// An h2 proxy stream is parked on the engine's async slot (h2_suspend_proxy),
// then driven here: connect upstream → send the synthesized h1 request (stashed
// in pending_synth) → accumulate the whole h1 response in upstream_recv_buf →
// re-encode it as h2 HEADERS+DATA on the stream. The h1 proxy streams response
// bytes raw; an h2 client needs frames, so we must buffer + re-frame. Bounded by
// the 16KB upstream_recv_buf (over-cap → 502). Deferred: chunked de-framing,
// streaming/large bodies with flow control, request bodies, backend failover.

// h2 response headers we must NOT forward: hop-by-hop / connection-specific
// (RFC 7540 §8.1.2.2) and content-length (http2_write_response re-derives it).
inline bool h2_drop_response_header(Str name) {
    const char* const kName = name.ptr;
    const i64 kLen = name.len.value();
    return http_header_name_eq_ci(kName, kLen, "connection", 10) ||
           http_header_name_eq_ci(kName, kLen, "keep-alive", 10) ||
           http_header_name_eq_ci(kName, kLen, "proxy-connection", 16) ||
           http_header_name_eq_ci(kName, kLen, "transfer-encoding", 17) ||
           http_header_name_eq_ci(kName, kLen, "te", 2) ||
           http_header_name_eq_ci(kName, kLen, "upgrade", 7) ||
           http_header_name_eq_ci(kName, kLen, "content-length", 14);
}

// Is `name` listed as a token in an upstream `Connection: a, b, c` header value?
// Such fields are connection-specific (hop-by-hop) and must not be forwarded to
// the HTTP/2 client (RFC 7230 §6.1 / RFC 7540 §8.1.2.2). Tokens are comma
// separated, case-insensitive, with optional surrounding whitespace.
inline bool h2_name_in_connection_tokens(Str connection_value, Str name) {
    detail::ConnectionOptions options{};
    return options.end.try_set(connection_value.len.value()) &&
           options.nominates(reinterpret_cast<const u8*>(connection_value.ptr), name);
}

// Close the upstream side and release its resources (fd, concurrency slot,
// response buffer). Shared by the success and failure paths.
template <typename Loop>
void h2_proxy_teardown_upstream(Loop* loop, Connection& conn) {
    // Detach the upstream slots BEFORE closing: on io_uring a multishot recv may
    // still have an in-flight terminal CQE after close(). With on_upstream_recv
    // null + upstream_abandoned set, the dispatch's stale-CQE guard ignores it
    // (won't re-enter h2_on_upstream_response on the next stream, won't close the
    // now-reused connection on a negative terminal). See EventLoopCRTP::dispatch.
    conn.on_upstream_recv = nullptr;
    conn.on_upstream_send = nullptr;
    conn.upstream_abandoned = true;
    // Record which in-flight upstream SQEs still reference connection state, so the
    // NEXT episode waits for their CQEs to drain before reusing that state. The
    // multishot recv shares the (conn_id, UpstreamRecv) user_data with the next
    // episode's recv; the in-flight send still sources pending_synth. (Both are
    // io_uring-only: epoll's recv/send complete synchronously, so neither flag is
    // ever armed there.) close() doesn't cancel these SQEs — their CQEs still come.
    if (conn.upstream_recv_armed) conn.h2_proxy_recv_draining = true;
    if (conn.upstream_send_armed) conn.h2_proxy_synth_quarantined = true;
    detach_upstream_close(loop, conn);
    // epoll-only: drop any partial upstream send still referencing pending_synth so
    // a later EPOLLOUT on a reused upstream fd can't ship overwritten bytes to the
    // next backend (io_uring uses the h2_proxy_synth_quarantined SQE-drain path).
    if constexpr (requires { loop->discard_upstream_send(conn); })
        loop->discard_upstream_send(conn);
    conn.upstream_recv_armed = false;
    conn.upstream_send_armed = false;
    release_upstream_slot(loop, conn);
    conn.upstream_recv_buf.reset();
}

// Flush a fully-serialized response (in `src`, length resp_len) for the suspended
// stream, clear the async slot, and resume reading frames once it drains
// (on_h2_sent sees async_stream == 0). `src` is copied into send_buf synchronously,
// so a caller-owned stack buffer is fine.
template <typename Loop>
void h2_proxy_flush(Loop* loop, Connection& conn, const u8* src, u32 resp_len) {
    Http2Conn* h2 = resolve_h2(loop, conn);
    if (h2) h2_clear_async(*h2);
    h2_async_epoch_leave(loop, conn);  // proxy episode done — release the config epoch
    if (resp_len == 0) {
        loop->close_conn(conn);
        return;
    }
    // The proxy left the connection idle on the keepalive wheel while upstream
    // I/O ran; refresh it so a client that stops reading the response can't strand
    // the connection with no timer to reap it.
    loop->timer.refresh(&conn, loop->keepalive_timeout);
    conn.send_progress = 0;
    conn.send_buf.reset();
    conn.send_buf.append_up_to_capacity(src, resp_len);
    conn.keep_alive = true;
    conn.transition_to_sending(&on_h2_sent<Loop>);
    if (!loop->submit_send(conn, conn.send_buf.data(), conn.send_buf.len())) {
        if (h2) h2_clear_outbound(*h2);
        loop->close_conn(conn);
    }
}

// Answer the suspended proxy stream with a synthetic status (502 upstream
// failure, 503 inflight cap) and tear down the upstream side.
template <typename Loop>
void h2_proxy_fail(
    Loop* loop, Connection& conn, u16 status, bool connect_failure, bool ordinary_timeout = false) {
    Http2Conn* h2 = resolve_h2(loop, conn);
    if (!h2) {
        loop->close_conn(conn);
        return;
    }
    const u32 kStreamId = h2->async_stream;
    const bool decorate_timeout =
        ordinary_timeout && status == 504 && conn.failure_policy_id == 0 &&
        conn.timeout_failure_policy_id == 0 &&
        conn.response_read_deadline_state == ResponseReadDeadlineState::None &&
        !conn.failure_policy_suppress_body && !h2->async_proxy_response_seen &&
        conn.upstream_recv_buf.len() == 0;
    // Serialize the synthetic response into bounded local scratch, NOT pending_synth:
    // on io_uring a timeout can fire while the upstream request send is still in
    // flight, and that SQE still sources pending_synth — overwriting it here would
    // corrupt the bytes the backend is reading. Decorated failures may carry
    // bounded committed headers, so use the same 16KiB cap as H2 synthesis.
    u8 scratch[Http2Conn::kBodySynthCap];
    H2Dispatch<Loop> d{loop, &conn, scratch, sizeof(scratch), 0, false};
    if (((connect_failure && status == 502) || decorate_timeout) &&
        (conn.resp_header_mutation_count != 0 || conn.resp_header_mutation_overflow)) {
        hpack::Header headers[Connection::kMaxRespHeaderMutations];
        range_int<0, __int128_t{Connection::kMaxRespHeaderMutations} + 1> header_count;
        bool valid = !conn.resp_header_mutation_overflow &&
                     conn.resp_header_mutation_count <= Connection::kMaxRespHeaderMutations;
        for (u32 mi = 0; mi < conn.resp_header_mutation_count && valid; mi++) {
            const auto& mutation = conn.resp_header_mutations[mi];
            if (mutation.mode != Connection::RespHeaderMutationMode::Remove &&
                !response_mutation_survives(conn, mi))
                continue;
            const bool remove = mutation.mode == Connection::RespHeaderMutationMode::Remove;
            if (validate_response_header(mutation.name.ptr,
                                         mutation.name.len,
                                         remove ? "" : mutation.value.ptr,
                                         remove ? StrLength{} : mutation.value.len) !=
                HttpHeaderValidation::Ok)
                valid = false;
            if (remove ||
                h2_is_prohibited_response_header(mutation.name.ptr, mutation.name.len.value()))
                continue;
            range_int<0, Connection::kMaxRespHeaderMutations> slot;
            if (!slot.try_set(header_count.value())) {
                valid = false;
                break;
            }
            slot.at(headers) = {mutation.name, mutation.value};
            header_count = slot + range_constant<1>();
        }
        if (valid)
            h2_emit_response(d,
                             kStreamId,
                             status,
                             headers,
                             header_count.template to<decltype(h2->async_stream)>(),
                             nullptr,
                             0);
        else
            h2_emit_status(d, kStreamId, 500);
    } else {
        h2_emit_status(d, kStreamId, status);
    }
    h2_proxy_teardown_upstream(loop, conn);
    unsigned resp_len = 0;
    if (!range_int{d.resp_len}.to(&resp_len)) resp_len = 0;
    h2_proxy_flush(loop, conn, scratch, resp_len);
}

template <typename Loop>
void h2_proxy_timeout(Loop* loop, Connection& conn) {
    record_passive_timeout(loop, conn);
    h2_proxy_fail(loop, conn, 504, false, true);
}

template <typename Loop>
void h2_proxy_fail(Loop* loop, Connection& conn, u16 status) {
    h2_proxy_fail(loop, conn, status, /*connect_failure=*/false);
}

// The full h1 upstream response is buffered in upstream_recv_buf. Re-encode it as
// h2 (:status + forwarded headers as HEADERS, body as DATA) for the stream.
template <typename Loop>
void h2_proxy_finish(Loop* loop,
                     Connection& conn,
                     const ParsedResponse& resp,
                     u32 hdr_end,
                     u32 body_len,
                     bool is_head) {
    Http2Conn* h2 = resolve_h2(loop, conn);
    if (!h2) {
        loop->close_conn(conn);
        return;
    }
    const u32 kStreamId = h2->async_stream;
    // If the upstream sent MORE headers than HttpResponseParser can hold, a later
    // Connection field naming an earlier (dropped) header is invisible to the
    // hop-by-hop filter below — we can't safely strip connection-specific headers,
    // so fail the stream. Keyed off headers_truncated (not header_count, which
    // saturates at kMaxHeaders): an exactly-full 64-header response is fully stored
    // and forwarded normally. kMaxHeaders is generous, so truncation is rare.
    if (resp.headers_truncated || resp.header_count > kMaxHeaders) {
        h2_proxy_fail(loop, conn, 502);
        return;
    }
    // Cache hits enter this common serializer without an origin response event;
    // only the real-origin parser above records passive health. Keep cache
    // invalidation bookkeeping here for unsafe cache-fill requests.
    http_cache_observe_status(conn, resp.status_code);
    if (!is_head) {
        const i64 total_len =
            range_int{hdr_end}.template to<i64>() + range_int{body_len}.template to<i64>();
        if (total_len < 0 ||
            total_len > range_int{conn.upstream_recv_buf.len()}.template to<i64>()) {
            h2_proxy_fail(loop, conn, 502);
            return;
        }
        http_cache_complete(conn, conn.upstream_recv_buf.data(), total_len);
    }
    constexpr i64 kMaxForwardHeaders =
        (range_constant<kMaxHeaders>() + range_constant<Connection::kMaxRespHeaderMutations>())
            .value();
    hpack::Header hdrs[kMaxForwardHeaders];
    range_int<0, kMaxForwardHeaders + 1> nhdrs;
    auto append = [&](Str name, Str value) {
        range_int<0, kMaxForwardHeaders> slot;
        if (!slot.try_set(nhdrs.value())) return false;
        slot.at(hdrs) = {name, value};
        nhdrs = slot + range_constant<1>();
        return true;
    };
    range_int<0, __int128_t{kMaxHeaders} + 1> resp_count;
    if (!resp_count.try_set(resp.header_count)) {
        h2_proxy_fail(loop, conn, 502);
        return;
    }
    for (range_int<0, kMaxHeaders> i; i.value() < resp_count.value();) {
        const auto& header = i.at(resp.headers);
        const Str kName = header.name;
        // content-length is normally dropped (http2_write_response re-derives it
        // from the DATA body), but a HEAD response carries no DATA, so keep the
        // upstream's so the client learns the corresponding GET body size.
        const bool is_content_length =
            http_header_name_eq_ci(kName.ptr, kName.len.value(), "content-length", 14);
        if (is_content_length ? is_head : !h2_drop_response_header(kName)) {
            // Fields named by ANY upstream Connection header are hop-by-hop (RFC 7230
            // §6.1) — scan every Connection field, not just the first.
            bool nominated = false;
            for (range_int<0, kMaxHeaders> j; j.value() < resp_count.value() && !nominated;) {
                const auto& conn_field = j.at(resp.headers);
                if (http_header_name_eq_ci(
                        conn_field.name.ptr, conn_field.name.len.value(), "connection", 10))
                    nominated = h2_name_in_connection_tokens(conn_field.value, kName);
                if (!j.try_set((j + range_constant<1>()).value())) break;
            }
            if (!nominated && !append(kName, header.value)) {
                h2_proxy_fail(loop, conn, 500);
                return;
            }
        }
        if (!i.try_set((i + range_constant<1>()).value())) break;
    }
    if (conn.resp_header_mutation_overflow ||
        conn.resp_header_mutation_count > Connection::kMaxRespHeaderMutations) {
        h2_proxy_fail(loop, conn, 500);
        return;
    }
    for (u32 mi = 0; mi < conn.resp_header_mutation_count; mi++) {
        // Superseded value-bearing entries may intentionally retain request-backed
        // views that were not stabilized. Do not dereference them after suspension;
        // Remove carries no value and must still be applied to the upstream fields.
        const auto& mutation = conn.resp_header_mutations[mi];
        if (mutation.mode != Connection::RespHeaderMutationMode::Remove &&
            !response_mutation_survives(conn, mi))
            continue;
        const bool remove = mutation.mode == Connection::RespHeaderMutationMode::Remove;
        if (validate_response_header(mutation.name.ptr,
                                     mutation.name.len,
                                     remove ? "" : mutation.value.ptr,
                                     remove ? StrLength{} : mutation.value.len) !=
            HttpHeaderValidation::Ok) {
            h2_proxy_fail(loop, conn, 500);
            return;
        }
        if (mutation.mode != Connection::RespHeaderMutationMode::Add) {
            const auto previous = nhdrs;
            nhdrs = {};
            for (range_int<0, kMaxForwardHeaders> i; i.value() < previous.value();) {
                const auto& field = i.at(hdrs);
                const bool matched = http_header_name_eq_ci(field.name.ptr,
                                                            field.name.len.value(),
                                                            mutation.name.ptr,
                                                            mutation.name.len.value());
                if (!matched && !append(field.name, field.value)) {
                    h2_proxy_fail(loop, conn, 500);
                    return;
                }
                if (!i.try_set((i + range_constant<1>()).value())) break;
            }
        }
        if (!remove && !h2_drop_response_header(mutation.name) &&
            !append(mutation.name, mutation.value)) {
            h2_proxy_fail(loop, conn, 500);
            return;
        }
    }
    const auto header_count = nhdrs.template to<decltype(resp.header_count)>();
    if (body_len != 0) {
        if (body_len > Http2Conn::kBodySynthCap ||
            range_int{hdr_end} + range_int{body_len} > conn.upstream_recv_buf.len() ||
            conn.upstream_send_armed || conn.on_upstream_send != nullptr ||
            h2->async_synth_sent != h2->async_synth_len || conn.h2_proxy_synth_quarantined ||
            h2->outbound_stream != 0) {
            h2_proxy_fail(loop, conn, 502);
            return;
        }
        // Preserve the body before retiring upstream_recv_buf. The owner points
        // only at this bounded scratch after teardown.
        const auto start = range_int{hdr_end}.min(range_constant<UINT32_MAX - 1>());
        const u8* body = conn.upstream_recv_buf.data() + start.index();
        memcpy(h2->pending_synth, body, body_len);
        u8 response_scratch[8192];
        H2Dispatch<Loop> d{loop, &conn, response_scratch, sizeof(response_scratch), 0, false};
        if (!h2_stage_owned_response(d,
                                     kStreamId,
                                     resp.status_code,
                                     hdrs,
                                     header_count,
                                     h2->pending_synth,
                                     body_len,
                                     H2OutboundBodySource::ProxySynth,
                                     nullptr)) {
            h2_proxy_fail(loop, conn, 502);
            return;
        }
        h2_commit_owned_hpack(d);
        h2_proxy_teardown_upstream(loop, conn);
        h2_clear_async(*h2);
        loop->timer.refresh(&conn, loop->keepalive_timeout);
        conn.send_progress = 0;
        conn.send_buf.reset();
        if (range_int{conn.send_buf.write(response_scratch, d.resp_len)}.value() != d.resp_len) {
            h2_clear_outbound(*h2);
            loop->close_conn(conn);
            return;
        }
        H2PumpStatus pump_status = H2PumpStatus::Blocked;
        const u32 data_len = h2_pump_outbound(
            *h2, conn.send_buf.write_ptr(), conn.send_buf.write_avail(), &pump_status);
        if (pump_status == H2PumpStatus::Invalid) {
            h2_clear_outbound(*h2);
            loop->close_conn(conn);
            return;
        }
        conn.send_buf.commit(data_len);
        conn.keep_alive = true;
        conn.transition_to_sending(&on_h2_sent<Loop>);
        if (!loop->submit_send(conn, conn.send_buf.data(), conn.send_buf.len())) {
            h2_clear_outbound(*h2);
            loop->close_conn(conn);
        }
        return;
    }

    // Bodyless proxy responses retain the existing bounded header path.
    const i64 body_offset = range_int{hdr_end}.template to<i64>();
    if (body_offset > range_int{conn.upstream_recv_buf.len()}.template to<i64>()) {
        h2_proxy_fail(loop, conn, 502);
        return;
    }
    const u8* body = conn.upstream_recv_buf.data() + body_offset;
    H2Dispatch<Loop> d{loop, &conn, h2->pending_synth, Http2Conn::kBodySynthCap, 0, false};
    // A re-framed response too large for the scratch buffer (large body OR large
    // header block) must NOT close the whole connection (dropping unrelated
    // streams), nor be reported as a generic 500. Disable the 500 fallback and, on
    // overflow, answer just this stream with 502 Bad Gateway.
    h2_emit_response(d,
                     kStreamId,
                     resp.status_code,
                     hdrs,
                     header_count,
                     body,
                     body_len,
                     /*allow_fallback=*/false);
    if (d.overflow || d.resp_len == 0) {
        d.resp_len = 0;
        d.overflow = false;
        h2_emit_status(d, kStreamId, 502);
    }
    h2_proxy_teardown_upstream(loop, conn);
    // Success path: the full upstream response already arrived, so the request
    // send long completed and pending_synth (d's buffer) is free to source from.
    unsigned resp_len = 0;
    if (!range_int{d.resp_len}.to(&resp_len)) resp_len = 0;
    h2_proxy_flush(loop, conn, h2->pending_synth, resp_len);
}

// Upstream response recv completion: accumulate in upstream_recv_buf until the
// full response is present (headers + content-length body, or close-delimited),
// then re-frame. Chunked and over-buffer responses fail closed (502).
template <typename Loop>
void h2_on_upstream_response(void* lp, Connection& conn, IoEvent ev) {
    auto* loop = static_cast<Loop*>(lp);
    Http2Conn* h2 = resolve_h2(loop, conn);
    if (!h2) {
        loop->close_conn(conn);
        return;
    }
    if (ev.result > 0 || conn.upstream_recv_buf.len() > 0) h2->async_proxy_response_seen = true;
    if (ev.result <= 0 && conn.upstream_recv_buf.len() == 0) {
        h2_proxy_fail(loop, conn, 502);
        return;
    }
    HttpResponseParser parser;
    ParsedResponse resp;
    resp.reset();
    parser.reset();
    ParseStatus ps =
        parser.parse(conn.upstream_recv_buf.data(), conn.upstream_recv_buf.len(), &resp);
    if (ps == ParseStatus::Error) {
        h2_proxy_fail(loop, conn, 502);
        return;
    }
    if (ps == ParseStatus::Incomplete) {
        // Headers not complete yet: need more bytes, unless the peer closed or the
        // buffer is full (header block larger than we will buffer).
        if (ev.result <= 0 || conn.upstream_recv_buf.write_avail() == 0) {
            h2_proxy_fail(loop, conn, 502);
            return;
        }
        if (!loop->submit_recv_upstream(conn)) h2_proxy_fail(loop, conn, 502);
        return;
    }
    const Http2Conn* passive_h2 = resolve_h2(loop, conn);
    record_passive_response_status(
        loop,
        passive_h2 ? passive_h2->async_cfg.config_ptr() : conn.request_config.config_ptr(),
        conn,
        resp.status_code);
    http_cache_observe_status(conn, resp.status_code);
    // Headers complete.
    const u32 kHdrEnd = parser.header_end;
    const auto header = range_int{kHdrEnd};
    const auto received = range_int{conn.upstream_recv_buf.len()};

    // 101 Switching Protocols means the backend upgraded — no final HTTP response
    // follows, and the h2 proxy can't tunnel an upgrade. Fail now (502) instead of
    // stalling until the upstream timeout (504).
    if (resp.status_code == 101) {
        h2_proxy_fail(loop, conn, 502);
        return;
    }
    // Discard other 1xx informational responses (100 Continue, 103 Early Hints):
    // they carry no body and precede the final response. Drop the 1xx block and
    // re-parse the remainder (it may already be buffered), else the final response
    // would be reframed as the body of a :status 1xx (or stall waiting on it).
    // (101 is handled above; this range covers 100/102/103/...)
    if (resp.status_code >= 100 && resp.status_code < 200) {
        if (header > received.value()) {
            h2_proxy_fail(loop, conn, 502);
            return;
        }
        const auto remaining = (received - header).max(range_constant<0>());
        range_int<0, UINT32_MAX> start;
        if (start.try_set_at_most(header, received - range_constant<1>()) &&
            conn.upstream_recv_slice) {
            __builtin_memmove(conn.upstream_recv_slice.data(),
                              conn.upstream_recv_slice.data() + start.index(),
                              remaining.to_u64());
        }
        conn.upstream_recv_buf.reset();
        if (remaining.value() > 0) {
            conn.upstream_recv_buf.commit(remaining.value());
            decltype(IoEvent::result) synth_result = 0;
            if (!remaining.to(&synth_result)) {
                h2_proxy_fail(loop, conn, 502);
                return;
            }
            IoEvent synth{conn.id,
                          synth_result,
                          0,
                          0,
                          IoEventType::UpstreamRecv,
                          0,
                          0,
                          conn.upstream_episode};
            h2_on_upstream_response<Loop>(lp, conn, synth);
        } else if (!loop->submit_recv_upstream(conn)) {
            h2_proxy_fail(loop, conn, 502);
        }
        return;
    }

    // No-body responses carry no body regardless of content-length: 204/205/304,
    // and any response to a HEAD request (the synthesized request is in
    // pending_synth, still intact here). Reframe immediately instead of waiting on
    // a body a keep-alive upstream will never send.
    const bool kHeadReq = h2->async_synth_len >= 4 && h2->pending_synth[0] == 'H' &&
                          h2->pending_synth[1] == 'E' && h2->pending_synth[2] == 'A' &&
                          h2->pending_synth[3] == 'D';
    if (resp.status_code == 204 || resp.status_code == 205 || resp.status_code == 304 || kHeadReq) {
        h2_proxy_finish(loop, conn, resp, kHdrEnd, 0, /*is_head=*/kHeadReq);
        return;
    }

    // Is the body fully buffered?
    if (header > received.value()) {
        h2_proxy_fail(loop, conn, 502);
        return;
    }
    const auto have_body = (received - header).max(range_constant<0>());
    u32 body_len = 0;
    bool complete = false;
    if (resp.chunked) {
        h2_proxy_fail(loop, conn, 502);  // chunked de-framing: follow-up
        return;
    }
    if (resp.has_content_length) {
        if (have_body >= resp.content_length) {
            if (!range_int{resp.content_length}.to(&body_len)) {
                h2_proxy_fail(loop, conn, 502);
                return;
            }
            complete = true;
        } else if (ev.result <= 0) {
            h2_proxy_fail(loop, conn, 502);  // closed/errored before the declared body → truncated
            return;
        }
    } else if (ev.result == 0) {
        body_len = have_body.to<decltype(body_len)>();  // close-delimited body, clean EOF
        complete = true;
    } else if (ev.result < 0) {
        // A reset / -ENOBUFS overflow must not be reframed as a successful partial
        // body (only a clean EOF terminates an until-close body).
        h2_proxy_fail(loop, conn, 502);
        return;
    }
    if (!complete) {
        if (conn.upstream_recv_buf.write_avail() == 0) {
            h2_proxy_fail(loop, conn, 502);  // response exceeds buffer
            return;
        }
        if (!loop->submit_recv_upstream(conn)) h2_proxy_fail(loop, conn, 502);
        return;
    }
    h2_proxy_finish(loop, conn, resp, kHdrEnd, body_len, /*is_head=*/false);
}

// Upstream request fully sent → start reading the response.
template <typename Loop>
void h2_on_upstream_request_sent(void* lp, Connection& conn, IoEvent ev) {
    auto* loop = static_cast<Loop*>(lp);
    if (ev.result < 0) {
        // On epoll the backend can reply early (e.g. an error response) and close
        // before our request finishes draining, so the send completes negative even
        // though a complete response is already buffered. Reframe it — as the HTTP/1
        // proxy does — rather than masking it with a synthetic 502. An EOF-signalling
        // event (result 0) makes h2_on_upstream_response serve a complete response or
        // 502 a truncated one; it never re-arms a recv on the now-dead fd.
        if (conn.upstream_recv_buf.len() > 0) {
            conn.set_slots(nullptr, nullptr, &h2_on_upstream_response<Loop>, nullptr);
            IoEvent eof{conn.id, 0, 0, 0, IoEventType::UpstreamRecv, 0, 0, conn.upstream_episode};
            h2_on_upstream_response<Loop>(lp, conn, eof);
            return;
        }
        h2_proxy_fail(loop, conn, 502);
        return;
    }
    // io_uring sends can complete short (full socket send buffer, large synthesized
    // header block). Treating a prefix as the whole request makes the backend stall
    // or parse a truncated request → the stream times out. Resubmit the remainder
    // until the full request is written, then read the response.
    Http2Conn* h2 = resolve_h2(loop, conn);
    if (!h2) {
        h2_proxy_fail(loop, conn, 502);
        return;
    }
    const auto next_sent =
        range_int{h2->async_synth_sent} + range_int{ev.result}.max(range_constant<0>());
    if (next_sent.value() > range_int{h2->async_synth_len}.value()) {
        h2_proxy_fail(loop, conn, 502);
        return;
    }
    h2->async_synth_sent = next_sent.min(range_constant<UINT32_MAX>()).to<unsigned>();
    if (h2->async_synth_sent < h2->async_synth_len) {
        // Slot is still h2_on_upstream_request_sent, so the next send CQE re-enters.
        const auto kRemaining = range_int{h2->async_synth_len} - range_int{h2->async_synth_sent};
        if (!loop->submit_send_upstream(conn,
                                        h2->pending_synth + range_int{h2->async_synth_sent}.index(),
                                        kRemaining.value()))
            h2_proxy_fail(loop, conn, 502);
        return;
    }
    // Don't arm this episode's recv while a previous torn-down episode's multishot
    // recv terminal is still in flight: it shares the (conn_id, UpstreamRecv)
    // user_data, so installing on_upstream_response now would let that stale CQE be
    // delivered to this stream. The terminal almost always drained during the
    // connect+send above (it's accounted in dispatch, which clears the flag); if it
    // somehow hasn't, fail this stream rather than risk misrouting (502, very rare).
    if (conn.h2_proxy_recv_draining) {
        h2_proxy_fail(loop, conn, 502);
        return;
    }
    conn.set_slots(nullptr, nullptr, &h2_on_upstream_response<Loop>, nullptr);
    // On epoll, EPOLLIN stayed armed while a partial request send drained, so an
    // upstream that replied early may already have bytes in upstream_recv_buf.
    // Process them now rather than only arming another recv (which could stall if
    // the backend sends nothing further).
    if (conn.upstream_recv_buf.len() > 0) {
        IoEvent synth{conn.id,
                      detail::checked_io_result(conn.upstream_recv_buf.len()),
                      0,
                      0,
                      IoEventType::UpstreamRecv,
                      0,
                      0,
                      conn.upstream_episode};
        h2_on_upstream_response<Loop>(lp, conn, synth);
        return;
    }
    if (!loop->submit_recv_upstream(conn)) h2_proxy_fail(loop, conn, 502);
}

// Upstream TCP connect completion → send the synthesized h1 request.
template <typename Loop>
void h2_on_upstream_connected(void* lp, Connection& conn, IoEvent ev) {
    auto* loop = static_cast<Loop*>(lp);
    Http2Conn* h2 = resolve_h2(loop, conn);
    const RouteConfig* const async_cfg = h2 ? h2->async_cfg.config_ptr() : nullptr;
    if (ev.result < 0) {
        record_passive_connect_result(loop, async_cfg, conn, ev.result);
        // Retry only this stream's connect completion, before any request send.
        // A reload may retire async_cfg while its epoch remains pinned: finish
        // that stream with an error instead of opening I/O for a retired config.
        const bool kCurrentConfig =
            h2 && async_cfg && (!loop->config_ptr || loop->config_ptr->config_ptr() == async_cfg);
        if (kCurrentConfig && ev.type == IoEventType::UpstreamConnect && ev.result != -ECANCELED &&
            ev.aux != kLocalSubmitFailureAux && h2->async_stream != 0 &&
            h2->async_kind == H2AsyncKind::Proxy &&
            conn.on_upstream_send == &h2_on_upstream_connected<Loop> && h2->async_synth_sent == 0 &&
            !h2->async_proxy_response_seen && !conn.upstream_send_armed &&
            !conn.upstream_recv_armed &&
            try_connect_next_backend_impl(
                loop, conn, async_cfg, h2->async_load_balance, &h2_on_upstream_connected<Loop>))
            return;
        h2_proxy_fail(loop, conn, 502, /*connect_failure=*/true);
        return;
    }
    record_passive_connect_result(loop, async_cfg, conn, 0);
    if (!loop->alloc_upstream_buf(conn)) {
        h2_proxy_fail(loop, conn, 502);
        return;
    }
    // Start the response buffer clean. A previous proxy on this connection may
    // have left stale bytes from a positive multishot recv CQE that landed after
    // its teardown reset; without this, the early-response path below would parse
    // them as this upstream's response. The old fd is long closed, so its CQEs
    // have drained by the time this fresh connect completes.
    conn.upstream_recv_buf.reset();
    // upstream_abandoned stays set: the new episode's recv carries its own handler,
    // so its CQEs are delivered regardless of the flag — the flag only suppresses
    // NULL-handler (stale) terminals, which is always what we want for an h2 proxy.
    // The h2_proxy_recv_draining guard (checked before arming the new recv in
    // h2_on_upstream_request_sent) is what prevents a stale terminal from being
    // misrouted to the new stream once its handler is installed.
    conn.set_slots(nullptr, nullptr, nullptr, &h2_on_upstream_request_sent<Loop>);
    h2->async_synth_sent = 0;  // track partial sends (h2_on_upstream_request_sent)
    // submit_send_upstream can fail to queue (io_uring SQE exhaustion); without a
    // completion the stream would park forever, so fail closed like a bad connect.
    if (!loop->submit_send_upstream(conn, h2->pending_synth, h2->async_synth_len))
        h2_proxy_fail(loop, conn, 502);
}

// Open the upstream connection for a proxy-suspended stream (called after the
// suspending batch flushes). Acquires an inflight slot, opens a socket, and
// connects; any failure answers the stream (502/503) instead of stalling.
template <typename Loop>
void h2_proxy_begin(Loop* loop, Connection& conn) {
    Http2Conn* h2 = resolve_h2(loop, conn);
    if (!h2) {
        h2_proxy_fail(loop, conn, 502);
        return;
    }
    h2->async_proxy_response_seen = false;
    h2->async_synth_sent = 0;
    const RouteConfig* cfg = h2->async_cfg.config_ptr();
    const u16 upstream_id = h2->async_upstream_id;
    if (cfg == nullptr || upstream_id >= cfg->upstream_count ||
        !forward_load_balance_valid(h2->async_load_balance)) {
        h2_proxy_fail(loop, conn, 502);
        return;
    }
    if constexpr (requires { loop->live_dns_target(cfg, upstream_id); }) {
        if (loop->live_dns_target(cfg, upstream_id)) {
            h2_proxy_fail(loop, conn, 503);
            return;
        }
    }
    http_cache_prepare(conn,
                       cfg,
                       packed_cache_route(range_int{h2->async_http_cache_route}, upstream_id),
                       h2->async_http_cache_ttl,
                       h2->pending_synth,
                       h2->async_synth_len);
    if (conn.http_cache_ttl && !cfg->upstreams[upstream_id].http2) {
        if (!loop->alloc_upstream_buf(conn)) {
            h2_proxy_fail(loop, conn, 503);
            return;
        }
        conn.upstream_recv_buf.reset();
        i64 length = 0;
        const auto result = http_cache_lookup(conn,
                                              h2->pending_synth,
                                              h2->async_synth_len,
                                              true,
                                              conn.upstream_recv_buf.write_ptr(),
                                              conn.upstream_recv_buf.write_avail(),
                                              &length);
        if (result == HttpCache::Result::OnlyCachedMiss) {
            h2_proxy_fail(loop, conn, 504);
            return;
        }
        if (result == HttpCache::Result::Hit) {
            // No upstream request is sent on a hit; retire the synthesized request
            // before the response serializer reuses its storage for the body.
            h2->async_synth_sent = h2->async_synth_len;
            conn.upstream_recv_buf.commit(length);
            HttpResponseParser parser;
            ParsedResponse response;
            parser.reset();
            response.reset();
            if (parser.parse(conn.upstream_recv_buf.data(),
                             conn.upstream_recv_buf.len(),
                             &response) != ParseStatus::Complete) {
                h2_proxy_fail(loop, conn, 502);
                return;
            }
            unsigned content_len = 0;
            if (!range_int{response.content_length}.to(&content_len)) {
                h2_proxy_fail(loop, conn, 502);
                return;
            }
            h2_proxy_finish(loop, conn, response, parser.header_end, content_len, false);
            return;
        }
    }
    // NOTE: upstream_abandoned stays true (set by the prior episode's teardown)
    // through the connect window — cleared only once the fresh upstream connects
    // (h2_on_upstream_connected). On io_uring a late negative terminal CQE from the
    // PREVIOUS upstream's multishot recv can still be in flight here; with the guard
    // up, the dispatch ignores it instead of spuriously closing this connection
    // before the new upstream has even connected. By the time the fresh connect
    // completes, the old fd's CQEs have drained (same reasoning as the recv-buf
    // reset in h2_on_upstream_connected).
    // Enter Proxying so the timer wheel uses the (shorter) upstream_timeout, not
    // keepalive: a backend that accepts then stalls is reaped on the configured
    // upstream deadline (the tick routes h2 conns to h2_proxy_fail(504)) instead
    // of holding the stream + inflight slot until keepalive. proxy_resp_started
    // stays false (h2 buffers the whole response before sending to the client).
    conn.state = ConnState::Proxying;
    conn.proxy_resp_started = false;
    // Refresh the wheel now so a CONNECT that hangs (never producing an
    // UpstreamConnect event to refresh it) is still reaped on upstream_timeout
    // rather than the much longer keepalive deadline it was last scheduled at.
    if constexpr (requires { loop->upstream_timeout; }) {
        loop->timer.refresh(&conn, loop->upstream_timeout);
    }
    const UpstreamTarget& target = cfg->upstreams[upstream_id];
    if (target.max_inflight != 0) {
        bool acquired = true;
        if constexpr (requires { loop->upstream_acquire(upstream_id, 1u); }) {
            acquired = loop->upstream_acquire(upstream_id, target.max_inflight);
        }
        if (!acquired) {
            h2_proxy_fail(loop, conn, 503);
            return;
        }
        conn.upstream_slot_held = true;
        conn.upstream_slot_uid = upstream_id;
    }
    const i32 kFd = UpstreamPool::create_socket();
    if (kFd < 0) {
        h2_proxy_fail(loop, conn, 502);
        return;
    }
    conn.upstream_fd = kFd;
    conn.upstream_idx = upstream_id;
    conn.upstream_attempts = 1;
    conn.upstream_start_us = monotonic_us();
    conn.set_slots(nullptr, nullptr, nullptr, &h2_on_upstream_connected<Loop>);
    const u32 kBackend = (target.hc_require_initial_success || target.failover_mask != 0) &&
                                 !current_health_generation(loop, cfg)
                             ? target.addr_count
                             : select_forward_backend(cfg,
                                                      conn.shard_id,
                                                      h2->async_load_balance,
                                                      upstream_id,
                                                      target.addr_count,
                                                      conn.upstream_start_us);
    detail::BackendSlot selected_backend;
    if (kBackend >= target.addr_count || !selected_backend.try_set(kBackend)) {
        h2_proxy_fail(loop, conn, 503);
        return;
    }
    conn.upstream_backend_idx = selected_backend.to<u8>();
    conn.upstream_attempted_backends = detail::backend_bit(selected_backend);
    hold_backend_active(conn, cfg);
    if (!loop->submit_connect(conn, &target.addrs[kBackend], sizeof(target.addrs[kBackend]))) {
        h2_proxy_fail(loop, conn, 502);
    }
}

template <typename Loop>
bool body_idle_configured(Loop* loop, const Connection& conn) {
    if constexpr (requires { loop->response_body_idle_configured(conn); })
        return loop->response_body_idle_configured(conn);
    return false;
}

template <typename Loop>
void on_response_header_sent(void* lp, Connection& conn, IoEvent ev) {
    auto* loop = static_cast<Loop*>(lp);

    if (conn.response_read_deadline_post_commit_phase !=
        ResponseReadDeadlinePostCommitPhase::None) {
        const bool send_owner_valid = [&]() {
            if constexpr (requires(
                              const Loop* candidate, const Connection& c, const IoEvent& event) {
                              candidate->response_read_deadline_send_completion_is_valid(
                                  c, event, ResponseReadDeadlineSendKind::Header);
                          }) {
                return loop->response_read_deadline_send_completion_is_valid(
                    conn, ev, ResponseReadDeadlineSendKind::Header);
            }
            return false;
        }();
        if (!send_owner_valid || ev.result <= 0 ||
            range_int{ev.result}.value() != range_int{conn.response_header_buf.len()}.value() ||
            conn.response_read_deadline_post_commit_phase !=
                ResponseReadDeadlinePostCommitPhase::HeaderSend ||
            !response_read_deadline_post_commit_is_stable(conn) ||
            conn.response_read_deadline_post_commit_inflight_body != 0 ||
            range_int{conn.upstream_send_len}.value() !=
                conn.response_read_deadline_post_commit_raw_header_end ||
            conn.upstream_recv_buf.len() < conn.upstream_send_len) {
            loop->close_conn(conn);
            return;
        }
        conn.clear_response_read_deadline_send_owner();
        consume_upstream_sent(conn);
        conn.response_read_deadline_post_commit_phase =
            ResponseReadDeadlinePostCommitPhase::WaitingBody;
        if constexpr (requires(Loop* candidate, Connection& c) {
                          candidate->defer_response_read_deadline_body_pump(c);
                      }) {
            loop->defer_response_read_deadline_body_pump(conn);
        } else {
            loop->close_conn(conn);
        }
        return;
    }

    if (ev.result <= 0) {
        loop->close_conn(conn);
        return;
    }
    if (conn.response_policy_id != 0 && !strict_response_upload_ready(conn)) {
        loop->close_conn(conn);
        return;
    }

    conn.set_slots(nullptr, nullptr, &on_response_body_recvd<Loop>, nullptr);
    const u32 kRemaining = consume_upstream_sent(conn);
    if (throttle_pause_before_pump(loop, conn, kRemaining)) return;
    if (kRemaining > 0) {
        IoEvent synth = {conn.id,
                         detail::checked_io_result(kRemaining),
                         0,
                         0,
                         IoEventType::UpstreamRecv,
                         0,
                         0,
                         conn.upstream_episode};
        on_response_body_recvd<Loop>(lp, conn, synth);
    } else {
        if constexpr (requires(Loop* candidate, Connection& c) {
                          candidate->start_response_splice_after_header(c);
                      }) {
            if (!body_idle_configured(loop, conn) && loop->start_response_splice_after_header(conn))
                return;
        }
        if (!loop->submit_recv_upstream(conn)) loop->close_conn(conn);
    }
}

template <typename Loop>
void on_complete_response_sent(void* lp, Connection& conn, IoEvent ev) {
    auto* loop = static_cast<Loop*>(lp);
    const bool send_owner_valid = [&]() {
        if constexpr (requires(const Loop* candidate, const Connection& c, const IoEvent& event) {
                          candidate->response_read_deadline_send_completion_is_valid(
                              c, event, ResponseReadDeadlineSendKind::Combined);
                      }) {
            return loop->response_read_deadline_send_completion_is_valid(
                conn, ev, ResponseReadDeadlineSendKind::Combined);
        }
        return false;
    }();
    if (!send_owner_valid || ev.result <= 0 ||
        conn.response_read_deadline_post_commit_phase !=
            ResponseReadDeadlinePostCommitPhase::CombinedSend ||
        !response_read_deadline_post_commit_is_stable(conn)) {
        loop->close_conn(conn);
        return;
    }

    const i64 header_len = conn.response_header_buf.len();
    const i64 body_len = conn.response_read_deadline_post_commit_declared_body;
    const i64 raw_header_end = conn.response_read_deadline_post_commit_raw_header_end;
    Http1BufferExtent rewritten, raw, body;
    if (!rewritten.try_set(header_len) || !raw.try_set(raw_header_end) || !body.try_set(body_len)) {
        loop->close_conn(conn);
        return;
    }
    const auto header_body_len = rewritten + body;
    const auto raw_body_len = raw + body;
    if (ev.result != header_body_len ||
        conn.response_read_deadline_post_commit_origin_received != body_len ||
        conn.response_read_deadline_post_commit_send_body != body_len ||
        conn.response_read_deadline_post_commit_downstream_submitted != body_len ||
        conn.response_read_deadline_post_commit_downstream_completed != 0 ||
        conn.response_read_deadline_post_commit_inflight_body != body_len ||
        conn.resp_body_mode != BodyMode::ContentLength || conn.resp_body_sent != header_body_len ||
        conn.resp_body_remaining != 0 || conn.upstream_send_len != raw_body_len ||
        conn.upstream_recv_buf.len() != raw_body_len) {
        loop->close_conn(conn);
        return;
    }

    // The completion proves that the header and staged body both reached the
    // client. Only now retire the original raw header+body prefix and let the
    // existing post-batch pump perform normal origin/request completion.
    conn.response_read_deadline_post_commit_downstream_completed = body_len;
    conn.response_read_deadline_post_commit_inflight_body = 0;
    if (consume_upstream_sent(conn) != 0 || conn.upstream_recv_buf.len() != 0) {
        loop->close_conn(conn);
        return;
    }
    conn.response_read_deadline_post_commit_phase =
        ResponseReadDeadlinePostCommitPhase::WaitingBody;
    if constexpr (requires(Loop* candidate, Connection& c) {
                      candidate->defer_response_read_deadline_body_pump(c);
                  }) {
        loop->defer_response_read_deadline_body_pump(conn);
    } else {
        loop->close_conn(conn);
    }
}

template <typename Loop>
void pump_response_read_deadline_body(Loop* loop, Connection& conn) {
    if (!response_read_deadline_post_commit_is_stable(conn) ||
        conn.response_read_deadline_post_commit_phase !=
            ResponseReadDeadlinePostCommitPhase::WaitingBody ||
        conn.response_read_deadline_post_commit_inflight_body != 0 || conn.send_armed) {
        loop->close_conn(conn);
        return;
    }
    conn.response_body_tail.consume(0, conn.chain_direct_recv_owner.active);
    if (conn.response_read_deadline_post_commit_terminal_pending) {
        if (conn.upstream_recv_armed || conn.upstream_recv_pause_cancel_pending ||
            conn.upstream_recv_cancel_inflight || conn.upstream_recv_pause_rearm_pending ||
            conn.upstream_recv_paused_for_send || !conn.response_read_timer_owner_is_neutral())
            return;
        if constexpr (requires(Loop* candidate, Connection& c, i64 target) {
                          candidate->finish_bounded_content_length_release(c, target, true, false);
                      }) {
            if (!loop->finish_bounded_content_length_release(
                    conn,
                    conn.response_read_deadline_post_commit_release_target,
                    conn.response_read_deadline_post_commit_close_after_drain,
                    /*schedule_body_pump=*/false)) {
                loop->close_conn(conn);
                return;
            }
        } else {
            loop->close_conn(conn);
            return;
        }
    }
    const i64 received = conn.response_read_deadline_post_commit_origin_received;
    const i64 completed = conn.response_read_deadline_post_commit_downstream_completed;
    range_int<0> received_bytes, completed_bytes, published, declared;
    if (!received_bytes.try_set(received) || !completed_bytes.try_set(completed) ||
        !declared.try_set(conn.response_read_deadline_post_commit_declared_body) ||
        completed > received || received_bytes - completed_bytes != conn.buffered_response_len()) {
        loop->close_conn(conn);
        return;
    }
    const bool complete_buffering = forward_response_buffering_uses_content_length_machinery(
        conn.response_read_deadline_buffering);
    const i64 publish_body =
        conn.response_read_deadline_buffering == ForwardResponseBufferingMode::Bounded
            ? conn.response_read_deadline_post_commit_release_target
        : complete_buffering ? conn.response_read_deadline_post_commit_send_body
                             : received;
    if (!published.try_set(publish_body) || publish_body > received || completed > publish_body) {
        loop->close_conn(conn);
        return;
    }
    const i64 remaining = (published - completed_bytes).value();
    i64 front = conn.buffered_response_front_size();
    // Study: combine complete already-published nodes up to a byte budget.
    // Never wait for a node or clip the next one just to fill a vector.
    const bool study_gather = [loop] {
        if constexpr (requires { loop->study_selective_vector; })
            return loop->study_selective_vector;
        return false;
    }();
    if (study_gather && !conn.tls_active && conn.response_body_tail.head &&
        conn.response_body_tail.head->next && conn.upstream_recv_buf.len() == 0) {
        const auto* next = conn.response_body_tail.head->next.get();
        const i64 next_len =
            range_int{next->len}.template to<i64>() - range_int{next->offset}.template to<i64>();
        constexpr i64 kGatherNodeMin = 32768;
        constexpr i64 kGatherBudget = 524288;
        if (next_len >= kGatherNodeMin) {
            const i64 combined = conn.buffered_response_send_span_size();
            if (combined <= remaining && combined <= kGatherBudget) front = combined;
        }
    }
    const i64 available = remaining < front ? remaining : front;
    if (available == 0) {
        if (conn.response_read_deadline_buffering == ForwardResponseBufferingMode::Bounded &&
            !conn.response_read_deadline_post_commit_close_after_drain &&
            received < conn.response_read_deadline_post_commit_declared_body)
            return;
        const bool combined_send_marker =
            conn.response_read_deadline_send_kind == ResponseReadDeadlineSendKind::Combined ||
            conn.on_send == &on_complete_response_sent<Loop>;
        const i64 combined_header_len = conn.response_header_buf.len();
        const i64 combined_body_len = conn.response_read_deadline_post_commit_declared_body;
        const bool response_body_sent_valid =
            combined_header_len >= 0 && publish_body >= 0 &&
            combined_header_len <= INT64_MAX - publish_body &&
            conn.resp_body_sent == combined_header_len + publish_body;
        i64 combined_total = 0;
        const bool kCombinedTotalValid =
            combined_header_len >= 0 && combined_body_len >= 0 &&
            combined_header_len <= INT64_MAX - combined_body_len &&
            (combined_total = combined_header_len + combined_body_len, true);
        const bool combined_terminal_valid =
            combined_body_len != 0 && kCombinedTotalValid && complete_buffering &&
            conn.state == ConnState::Sending && conn.req_start_us != 0 && !conn.epoch_held &&
            conn.on_send == &on_complete_response_sent<Loop> &&
            conn.response_read_deadline_send_kind == ResponseReadDeadlineSendKind::Combined &&
            !conn.response_read_deadline_send_owner_active &&
            conn.response_read_deadline_send_owner_generation != 0 &&
            conn.response_read_deadline_send_tombstone_generation ==
                conn.response_read_deadline_send_owner_generation &&
            conn.response_read_deadline_send_deadline_generation ==
                conn.response_read_deadline_post_commit_generation &&
            conn.response_read_deadline_send_deadline_generation ==
                conn.response_read_deadline_generation &&
            conn.response_read_deadline_send_upstream_episode ==
                conn.response_read_deadline_post_commit_episode &&
            conn.response_read_deadline_post_commit_response_class ==
                CompleteContentLengthResponseClass::BoundedPositiveBody &&
            conn.response_read_deadline_post_commit_send_body == combined_body_len &&
            conn.response_read_deadline_post_commit_origin_received == combined_body_len &&
            conn.response_read_deadline_post_commit_downstream_submitted == combined_body_len &&
            conn.response_read_deadline_post_commit_downstream_completed == combined_body_len &&
            conn.response_read_deadline_post_commit_inflight_body == 0 &&
            conn.response_read_deadline_post_commit_declared_body == combined_body_len &&
            conn.response_read_deadline_send_src.data() == conn.response_header_buf.data() &&
            range_int{conn.response_read_deadline_send_len}.value() == combined_total &&
            conn.response_read_deadline_send_fd == conn.fd && conn.resp_body_remaining == 0 &&
            conn.resp_body_sent == combined_total && conn.upstream_send_len == 0 &&
            conn.upstream_recv_buf.len() == 0 && !conn.send_armed && conn.send_progress == 0;
        if (combined_send_marker && !combined_terminal_valid) {
            loop->close_conn(conn);
            return;
        }
        if (complete_buffering && conn.response_read_deadline_post_commit_close_after_drain) {
            const ResponseReadDeadlineUploadProof close_proof = conn.response_read_deadline_upload;
            const bool explicit_close = close_proof.downstream_close;
            const bool persistence_owner_stable =
                explicit_close ? complete_content_length_explicit_close_is_stable(conn, close_proof)
                               : response_read_deadline_default_persistence_is_stable(conn);
            const bool response_fully_drained =
                conn.response_read_deadline_post_commit_downstream_submitted == publish_body &&
                conn.response_read_deadline_post_commit_downstream_completed == publish_body &&
                conn.response_read_deadline_post_commit_inflight_body == 0 && !conn.send_armed &&
                !conn.response_read_deadline_send_owner_active && conn.send_progress == 0 &&
                (conn.response_read_deadline_buffering == ForwardResponseBufferingMode::Bounded
                     ? declared - published == conn.resp_body_remaining
                     : conn.resp_body_remaining == 0) &&
                response_body_sent_valid;
            const bool combined_completion_valid = combined_terminal_valid;
            const bool completion_callback_valid =
                publish_body == 0
                    ? conn.on_send == &on_response_header_sent<Loop>
                    : conn.on_send == &on_response_body_sent<Loop> || combined_completion_valid;
            const bool request_completion_owner_valid = conn.state == ConnState::Sending &&
                                                        completion_callback_valid &&
                                                        conn.req_start_us != 0 && !conn.epoch_held;
            if (!persistence_owner_stable || !response_fully_drained ||
                !request_completion_owner_valid) {
                loop->close_conn(conn);
                return;
            }
            conn.clear_slots();
            on_request_complete(loop, conn, conn.resp_status, conn.resp_body_sent);
            loop->epoch_leave();
            conn.clear_response_read_deadline();
            if (explicit_close) {
                // Preserve the explicit-close retirement rendezvous: it owns
                // terminal transport settlement, never successor dispatch.
                conn.http1_prebuilt_deadline_upload = close_proof;
                if constexpr (requires(Loop* candidate, Connection& c) {
                                  candidate->defer_http1_request_boundary(c);
                              }) {
                    if (conn.upstream_retirement_active && loop->defer_http1_request_boundary(conn))
                        return;
                }
            }
            // A default-persistent request reached a verified truncated
            // response terminal.  The transaction is complete, but the
            // connection is not reusable and must not dispatch a successor.
            close_conn_after_complete_response(loop, conn);
            return;
        }
        if (received == conn.response_read_deadline_post_commit_declared_body) {
            if constexpr (requires(Loop* candidate, Connection& c) {
                              candidate->retire_response_read_deadline_origin(c);
                          }) {
                if (!loop->retire_response_read_deadline_origin(conn)) {
                    loop->close_conn(conn);
                    return;
                }
            } else {
                loop->close_conn(conn);
                return;
            }
            // The post-commit Send owner is already tombstoned and the exact
            // origin episode is under strict retirement.  Detach the completed
            // Header/Body callbacks before proxy_stream_complete parks request
            // 2; otherwise the rendezvous correctly refuses to hand a fresh
            // request to a connection that still advertises an old Send owner.
            conn.clear_slots();
            proxy_stream_complete<Loop>(loop, conn);
        }
        return;
    }
    range_int<1, __int128_t{UINT32_MAX} + 1> bounded_send_len;
    range_int<0> body_remaining;
    i64 next_sent = conn.resp_body_sent;
    i64 next_submitted = completed;
    if (!bounded_send_len.try_set(available) || available > front ||
        conn.response_read_deadline_post_commit_downstream_submitted != completed ||
        !body_remaining.try_set(conn.resp_body_remaining) || body_remaining < available ||
        next_sent < 0 || !try_add_to(&next_sent, bounded_send_len.value()) ||
        !try_add_to(&next_submitted, bounded_send_len.value())) {
        loop->close_conn(conn);
        return;
    }
    const u32 send_len = bounded_send_len.to<u32>();
    conn.response_read_deadline_post_commit_downstream_submitted = next_submitted;
    conn.response_read_deadline_post_commit_inflight_body = available;
    conn.resp_body_remaining = (body_remaining - bounded_send_len).value();
    conn.resp_body_sent = next_sent;
    conn.upstream_send_len = send_len;
    conn.response_read_deadline_post_commit_phase = ResponseReadDeadlinePostCommitPhase::BodySend;
    conn.transition_to_sending(&on_response_body_sent<Loop>);
    if (!client_send(loop, conn, conn.buffered_response_data(), send_len))
        close_conn_if_live(loop, conn);
}

// Plaintext body relay (io_uring): send the upstream slice that holds this
// chunk while the next one-shot upstream recv fills the connection's second
// slice, instead of waiting for the send before receiving again. Applies only
// to a whole-buffer chunk that does not finish the body; the final chunk and
// every ineligible owner keep the serialized pump. Returns true once it owns
// the chunk (the connection may have been closed on submission failure).
template <typename Loop>
bool start_upstream_body_relay(Loop* loop, Connection& conn, u32 send_len) {
    if constexpr (!(requires(Loop* l, Connection& c) {
                      l->upstream_body_relay_eligible(c);
                      l->alloc_upstream_relay_slice(c);
                      l->rotate_relay_slices(c);
                  })) {
        return false;
    } else {
        if (send_len == 0 || send_len != conn.upstream_recv_buf.len() ||
            proxy_body_complete(conn) || !loop->upstream_body_relay_eligible(conn) ||
            !loop->alloc_upstream_relay_slice(conn))
            return false;
        if (!loop->rotate_relay_slices(conn)) return false;
        conn.upstream_relay_send_len = send_len;
        if (conn.resp_body_sent < 0 ||
            !try_add_to(&conn.resp_body_sent, range_int{send_len}.value())) {
            close_conn_if_live(loop, conn);
            return true;
        }
        conn.state = ConnState::Sending;
        conn.set_slots(
            nullptr, &on_response_body_sent<Loop>, &on_response_body_recvd<Loop>, nullptr);
        if (!client_send(loop, conn, conn.upstream_relay_slice.data(), send_len)) {
            close_conn_if_live(loop, conn);
            return true;
        }
        // If the submission queue had room only for the send, the recv is
        // armed by on_response_body_sent once the send completes.
        loop->submit_recv_upstream(conn);
        return true;
    }
}

template <typename Loop>
void on_response_body_recvd(void* lp, Connection& conn, IoEvent ev) {
    auto* loop = static_cast<Loop*>(lp);
    if constexpr (requires { loop->disarm_response_body_idle(conn); }) {
        if (ev.result > 0 &&
            (conn.response_body_idle_armed || conn.response_body_idle_expiry_pending) &&
            conn.response_body_idle_episode == ev.upstream_episode)
            loop->disarm_response_body_idle(conn);
    }

    if (ev.result <= 0) {
        // -ENOBUFS is the backend's "recv buffer full, couldn't read" signal, not
        // a terminal error: it surfaces when a downstream send is still draining
        // the buffer (e.g. a throttled burst the client hasn't consumed yet) while
        // the level-triggered upstream fd reports more data. The event is built at
        // backend-recv time and may be processed after the buffer state changed, so
        // act on the *current* state: if the buffer is still full a downstream send
        // is draining it and on_response_body_sent is guaranteed to re-arm the
        // upstream recv — disarm now to avoid spinning on the level-triggered fd.
        // If the buffer already has space the event is stale (the send completed
        // and the pump already re-armed or @throttle-paused); leave that state
        // untouched so we neither undo a re-arm nor undo a pause.
        if (ev.result == -ENOBUFS) {
            // For an io_uring TLS proxy stream, -ENOBUFS means the backend already
            // discarded the uncopied suffix of an overflowing multishot CQE (it
            // copies min(nbytes, avail) and reports -ENOBUFS — see io_uring_backend).
            // Those upstream body bytes are gone and can never be replayed, so any
            // tls_proxy_stream overflow must fail closed — not only the parked-tail
            // case. A single wait() batch harvests the whole CQE burst before the
            // first callback drains the buffer, so the 16 KiB upstream_recv_buf can
            // overflow even when no tail is parked (tls_send_src == nullptr).
            if (conn.tls_proxy_stream) {
                loop->close_conn(conn);
                return;
            }
            // Plaintext path. On epoll the bytes remain on the level-triggered fd
            // and are re-read after the pause, which can't fail (returns true), so
            // this is a benign pause-on-full. On io_uring the pause is an async
            // cancel that can fail under SQ pressure — and a still-live provided-
            // buffer multishot keeps discarding overflow bytes (truncation), so fail
            // closed there. (uses_iouring_tls is false here; the gate is io_uring-vs-
            // epoll, expressed via the nodiscard'd pause returning false only on io_uring.)
            if (conn.upstream_recv_buf.write_avail() == 0 && !loop->pause_upstream_recv(conn))
                loop->close_conn(conn);
            return;
        }
        // io_uring TLS: the body may be fully buffered and still draining to the
        // client (the multishot upstream recv was cancelled, but an EOF CQE can
        // already be queued, or the backend closes right after the response).
        // Closing now would truncate ciphertext still in tls_out_buf — let the
        // drain complete the request.
        if (conn.resp_fully_buffered) return;
        if (conn.resp_body_mode == BodyMode::UntilClose) {
            if (conn.uses_iouring_tls()) {
                // Close-delimited: EOF is the body terminator, so the downstream
                // HTTP/1.1 response must also end by closing — force a
                // non-keepalive completion. Any ciphertext still in tls_out_buf
                // must flush first, so mark complete-on-drain (complete now only if
                // nothing is buffered).
                conn.keep_alive = false;
                conn.tls_proxy_stream = true;
                conn.resp_fully_buffered = true;
                if (!conn.tls_out_inflight && conn.tls_out_buf.len() == 0)
                    proxy_stream_complete<Loop>(loop, conn);
                return;
            }
            on_request_complete(loop, conn, conn.resp_status, conn.resp_body_sent);
            loop->epoch_leave();
            // The FIN also frames this close-delimited body.
            close_conn_after_complete_response(loop, conn);
            return;
        }
        // A parked TLS proxy tail still owns the final body bytes: the body parser
        // already completed (resp_body_remaining hit 0 / chunk parser Complete
        // before tls_fill_output parked the unencrypted remainder), but
        // resp_fully_buffered isn't set until proxy_tls_parked_drained finishes it.
        // A racing upstream EOF in that window must not drop the draining
        // ciphertext — it is complete-on-drain, so ignore it. (A tail parked
        // mid-body — body NOT complete — is a genuine upstream truncation, so fall
        // through to close.)
        if (conn.tls_proxy_stream && conn.tls_send_src.valid() && proxy_body_complete(conn)) return;
        loop->close_conn(conn);
        return;
    }

    // A TLS proxy tail is parked at the front of upstream_recv_buf (tls_send_src),
    // and the multishot recv may have raced a positive CQE in behind it before
    // pause_upstream_recv's cancel landed. Defer: re-running tls_fill_output over
    // upstream_recv_buf.data() now would re-encrypt the parked tail (the drain path
    // still owns it via tls_send_src/off) and double-count the body. The parked
    // drain replays these appended bytes once the remainder finishes
    // (proxy_tls_parked_drained → consume_upstream_sent → synthetic recv).
    if (conn.tls_proxy_stream && conn.tls_send_src.valid()) return;

    // A relayed chunk's client send still reads the other slice. Keep these
    // bytes buffered; on_response_body_sent replays them once that send drains.
    if (conn.upstream_relay_send_len != 0) return;

    const u32 kDataLen = conn.upstream_recv_buf.len();
    if (conn.resp_body_mode == BodyMode::ContentLength && conn.resp_body_remaining < 0) {
        loop->close_conn(conn);
        return;
    }
    if (conn.response_policy_id != 0 && conn.resp_body_mode == BodyMode::ContentLength &&
        range_int{kDataLen}.value() > conn.resp_body_remaining) {
        // The strict profile cannot safely recover from bytes beyond its exact
        // framing. Once headers are committed, close both legs rather than pool
        // or expose a desynchronized downstream stream.
        loop->close_conn(conn);
        return;
    }
    i64 send_len = range_int{kDataLen}.value();

    if (conn.resp_body_mode == BodyMode::ContentLength) {
        range_int<0> remaining;
        if (!remaining.try_set(conn.resp_body_remaining)) {
            loop->close_conn(conn);
            return;
        }
        const auto consume = remaining.min(range_int{kDataLen});
        conn.resp_body_remaining = (remaining - consume).value();
        send_len = consume.value();
    } else if (conn.resp_body_mode == BodyMode::Chunked) {
        const u8* body_data = conn.upstream_recv_buf.data();
        range_int<0, __int128_t{UINT32_MAX} + 1> pos;
        while (pos.value() < range_int{kDataLen}.value()) {
            i64 consumed = 0, out_start = 0, out_len = 0;
            const ChunkStatus kChunkStatus =
                conn.resp_chunk_parser.feed(body_data + pos.value(),
                                            (range_int{kDataLen} - pos).value(),
                                            &consumed,
                                            &out_start,
                                            &out_len);
            range_int<0, __int128_t{UINT32_MAX} + 1> consumed_bytes;
            if (!consumed_bytes.try_set(consumed) || !pos.try_set((pos + consumed_bytes).value())) {
                loop->close_conn(conn);
                return;
            }

            if (kChunkStatus == ChunkStatus::Done) break;
            if (kChunkStatus == ChunkStatus::Error) {
                loop->close_conn(conn);
                return;
            }
            if (kChunkStatus == ChunkStatus::NeedMore) break;
        }
        send_len = pos.value();
    }

    range_int<0, __int128_t{UINT32_MAX} + 1> bounded_send;
    if (!bounded_send.try_set(send_len)) {
        loop->close_conn(conn);
        return;
    }

    // Proxy-over-TLS on io_uring: encrypt this body chunk straight into the owned
    // tls_out_buf (read/drain decoupled — no client_send / on_response_body_sent
    // round-trip). The request completes from tls_on_out_drain once the buffer
    // empties with resp_fully_buffered set. The `if constexpr` compiles this only
    // for loops with the io_uring-TLS send interface (Epoll terminates TLS inside
    // the backend and never reaches here with uses_iouring_tls()).
    if constexpr (requires(Loop* l, Connection& cc) {
                      l->submit_send_raw(cc, static_cast<const u8*>(nullptr), 0u);
                      Loop::kTlsDrainChunk;
                  }) {
        if (conn.uses_iouring_tls()) {
            conn.tls_proxy_stream = true;
            i64 encrypted = 0;
            const TlsFill kFill = tls_fill_output<Loop>(
                loop, conn, conn.upstream_recv_buf.data(), send_len, &encrypted);
            range_int<0, __int128_t{UINT32_MAX} + 1> physical;
            if (kFill == TlsFill::Fatal || !physical.try_set(encrypted)) {
                loop->close_conn(conn);
                return;
            }
            const u32 enc = physical.to<u32>();
            if (kFill != TlsFill::Done) {
                // NeedRoom (buffer filled mid-chunk) or NeedRead (SSL_write needs
                // peer input, e.g. a TLS 1.3 KeyUpdate during the response). Park
                // the unencrypted tail and pause the upstream read; the drain (and,
                // for NeedRead, the next client recv) re-encrypt it via
                // proxy_tls_parked_drained rather than truncating the download.
                decltype(conn.tls_send_len) remaining = 0;
                if (!(bounded_send - physical).to(&remaining) ||
                    !try_add_to(&conn.resp_body_sent, physical.value())) {
                    loop->close_conn(conn);
                    return;
                }
                throttle_advance(conn, physical);
                conn.upstream_send_len = enc;
                consume_upstream_sent(conn);  // shift past encrypted; tail now at front
                conn.tls_send_src = View::Borrowed::from(conn.upstream_recv_buf.data(), remaining);
                conn.tls_send_len = remaining;
                conn.tls_send_off = 0;
                // Cancel the multishot recv; the cancel SQE can fail to queue under
                // SQ pressure, leaving it live — fail closed rather than overflow.
                if (!loop->pause_upstream_recv(conn)) {
                    loop->close_conn(conn);
                    return;
                }
                if (kFill == TlsFill::NeedRead) {
                    conn.tls_pending_on_recv = &tls_resume_pending_send_recv<Loop>;
                    if (!conn.recv_armed && !loop->submit_recv(conn)) loop->close_conn(conn);
                }
                return;
            }
            if (!try_add_to(&conn.resp_body_sent, physical.value())) {
                loop->close_conn(conn);
                return;
            }
            throttle_advance(conn, physical);
            const bool kBodyDone = proxy_body_complete(conn);
            conn.upstream_send_len = enc;
            const u32 kRemaining = consume_upstream_sent(conn);  // shift past encrypted chunk
            if (kBodyDone) {
                conn.resp_fully_buffered = true;  // completes when tls_out_buf drains
                if (!loop->pause_upstream_recv(conn)) loop->close_conn(conn);  // stop multishot
                return;
            }
            if (kRemaining > 0) {
                // Bytes already in upstream_recv_buf (the multishot raced them in).
                // Honor @throttle before replaying them, like the plaintext path:
                // throttle_advance above may have pushed throttle_tat_ns into the
                // future, so park the buffered remainder for the byte budget (it
                // stays in upstream_recv_buf — no memory growth — and replays on the
                // throttle timer) rather than bursting past the configured rate.
                if (throttle_pause_before_pump(loop, conn, kRemaining)) return;
                // Not throttled: encrypt now (memory safety — the watermark only
                // gates *new* reads; one recv's worth fits under kTlsRecordMax).
                IoEvent synth = {conn.id,
                                 detail::checked_io_result(kRemaining),
                                 0,
                                 0,
                                 IoEventType::UpstreamRecv,
                                 0,
                                 0,
                                 conn.upstream_episode};
                on_response_body_recvd<Loop>(lp, conn, synth);  // drain the rest of this recv
                return;
            }
            // The high watermark is the hard (memory-safety) stop and is checked
            // BEFORE throttle so the throttle timer's resume never re-arms a read
            // while the buffer is still full. Below the high watermark the buffer
            // only drains, so a throttle pause/resume here can't overflow it.
            if (range_int{conn.tls_out_buf.len()}.value() >= Loop::kTlsOutHigh) {
                conn.tls_recv_paused_hw = true;
                observe_iouring_tls_high_water_pause();
                // Cancel may fail to queue (SQ full) — close rather than let the
                // multishot keep filling above the stop line.
                if (!loop->pause_upstream_recv(conn)) loop->close_conn(conn);
                return;
            }
            if (throttle_pause_before_pump(loop, conn, kRemaining)) return;
            // Unconditional (see tls_on_out_drain): submit_recv_upstream self-guards
            // the armed/cancel-pending race and fails only on a real add_recv error.
            if (!loop->submit_recv_upstream(conn)) {
                loop->close_conn(conn);
            }
            return;
        }
    }

    if constexpr (requires(Loop* candidate, Connection& c, u32 n) {
                      candidate->arm_response_splice_after_prefix(c, n);
                  }) {
        if (!body_idle_configured(loop, conn) &&
            loop->arm_response_splice_after_prefix(
                conn, bounded_send.to<decltype(conn.upstream_send_len)>())) {
            // The serialized prefix is sent by the ordinary Send owner.  The
            // splice state machine is admitted only from its completion, after
            // upstream_recv_buf and all old recv ownership are neutral.
            conn.relay_owner.admit_after_prefix = true;
        } else if (!body_idle_configured(loop, conn) &&
                   start_upstream_body_relay<Loop>(
                       loop, conn, bounded_send.to<decltype(conn.upstream_send_len)>())) {
            return;
        }
    } else if (!body_idle_configured(loop, conn) &&
               start_upstream_body_relay<Loop>(
                   loop, conn, bounded_send.to<decltype(conn.upstream_send_len)>())) {
        return;
    }

    i64 next_sent = conn.resp_body_sent;
    if (!try_add_to(&next_sent, bounded_send.value())) {
        loop->close_conn(conn);
        return;
    }
    conn.resp_body_sent = next_sent;
    conn.upstream_send_len = bounded_send.to<decltype(conn.upstream_send_len)>();
    conn.transition_to_sending(&on_response_body_sent<Loop>);
    if (!client_send(loop, conn, conn.upstream_recv_buf.data(), send_len) && conn.fd >= 0)
        loop->close_conn(conn);
}

// The proxy response body is fully forwarded: release the upstream slot,
// complete the request, close upstream, and continue the connection (keep-alive
// pipeline / next request). Factored out of on_response_body_sent so the
// io_uring-TLS owned-buffer path (tls_on_out_drain, see docs/iouring-tls-output-
// buffer.md) shares the exact completion logic. tls_proxy_stream /
// resp_fully_buffered are per-response — cleared here, the keep-alive boundary.
template <typename Loop>
void proxy_stream_complete(Loop* loop, Connection& conn) {
    if constexpr (requires { loop->disarm_response_body_idle(conn); })
        loop->disarm_response_body_idle(conn);
    if (conn.response_policy_id != 0 && !strict_response_upload_ready(conn)) {
        loop->close_conn(conn);
        return;
    }
    if (!prepare_clean_strict_upstream_retirement(loop, conn)) return;
    if constexpr (requires { loop->study_note_proxy_complete(conn); })
        loop->study_note_proxy_complete(conn);
    conn.tls_proxy_stream = false;
    conn.resp_fully_buffered = false;
    conn.tls_recv_paused_hw = false;  // per-response; must not leak into the next request
    // A throttle pause + armed throttle timer are also per-response. If the body
    // completes (parked/raced tail) before the timer fires, clear the pause so a
    // leaked tick is a no-op — both backends dispatch throttle_resume only while
    // throttle_paused — instead of resuming a pump against the next request's state.
    const bool kWasThrottled = conn.throttle_paused;
    conn.throttle_paused = false;
    conn.throttle_pending_len = 0;
    // Surplus upstream bytes after the self-framed body — left in the buffer by the
    // body pump (already consumed from the socket, so take_idle's MSG_PEEK can't see
    // them) — mean a desynced/overlong backend; don't pool such a connection. (A
    // TLS-proxied stream parks its tail in this buffer legitimately, so skip the
    // check there to avoid needlessly dropping a reusable connection.)
    if (!conn.tls_proxy_stream && conn.upstream_recv_buf.len() > 0)
        conn.upstream_keep_alive = false;
    // The strict response profile deliberately never parks an upstream socket:
    // nginx's literal proxy_pass opens a fresh backend connection for each
    // request in the pinned compatibility experiment.  Any bytes beyond the
    // declared body are discarded after the downstream response completed;
    // bytes observed before completion are still rejected by the body pump.
    if (conn.response_policy_id != 0) conn.upstream_keep_alive = false;
    conn.upstream_recv_buf.reset();
    if constexpr (requires { loop->release_upstream_relay_slice(conn); })
        loop->release_upstream_relay_slice(conn);
    release_upstream_slot(loop, conn);  // free the backend slot promptly

    on_request_complete(loop, conn, conn.resp_status, conn.resp_body_sent);
    loop->epoch_leave();
    drop_response_mutation_snapshot(conn);

    // Mirror on_proxy_response_sent: during graceful drain, close the upstream
    // (close_conn closes upstream_fd) rather than parking it in the idle pool.
    // No further request should reuse a draining shard's backend sockets, and a
    // pooled fd would otherwise survive until sweep/shutdown. This is-draining
    // check therefore precedes release_upstream_conn (which would pool a
    // reusable fd). A normal (non-draining) completion still pools as before.
    if (loop->is_draining()) {
        close_conn_after_complete_response(loop, conn);
        return;
    }

    release_upstream_conn(loop, conn);  // pool for reuse if keep-alive, else close

    if (!conn.keep_alive) {
        close_conn_after_complete_response(loop, conn);
        return;
    }

    // Runs before the boundary can park: a parked connection is reaped only by the
    // keepalive wheel. If this response was throttled, arm_throttle_timer pulled
    // the connection off the keepalive wheel (the precise timer owned its wakeup). Now that the
    // throttle pause is cleared (its timer tick is a no-op), restore the normal
    // keepalive deadline — otherwise an idle keep-alive client could hold the slot
    // open indefinitely (precise-timer path) or be closed at the short throttle
    // delay (wheel fallback) instead of keepalive_timeout. The pipeline paths below
    // dispatch a buffered request immediately (which re-refreshes), but the idle
    // header-read path has no other wakeup to re-arm it.
    if constexpr (requires { loop->timer.refresh(&conn, loop->keepalive_timeout); }) {
        if (kWasThrottled) loop->timer.refresh(&conn, loop->keepalive_timeout);
    }

    if constexpr (requires(Loop* candidate, Connection& c) {
                      candidate->defer_http1_request_boundary(c);
                  }) {
        if (loop->defer_http1_request_boundary(conn)) return;
    }

    if (conn.pipeline_stash_len > 0 && conn.recv_buf.len() > 0) {
        if (pipeline_transition_status(conn) != PipelineTransitionResult::Advanced) {
            loop->close_conn(conn);
            return;
        }
        // Shift the late bytes in their own buffer. Its capacity can exceed the
        // upstream receive slice once the downstream buffer has grown.
        if (pipeline_recover(conn) != PipelineTransitionResult::Advanced) {
            conn.pipeline_stash_len = 0;
            conn.send_buf.reset();
            loop->close_conn(conn);
            return;
        }
        conn.upstream_recv_buf.reset();
        pipeline_dispatch<Loop>(loop, conn);
        return;
    }
    const PipelineTransitionResult kTransition = pipeline_recover(conn);
    if (kTransition == PipelineTransitionResult::Advanced) {
        pipeline_dispatch<Loop>(loop, conn);
        return;
    }
    if (kTransition == PipelineTransitionResult::LimitExceeded) {
        loop->close_conn(conn);
        return;
    }
    if (conn.recv_buf.len() > 0) {
        const PipelineTransitionResult kBufferedTransition = pipeline_advance(conn);
        if (kBufferedTransition == PipelineTransitionResult::LimitExceeded) {
            loop->close_conn(conn);
            return;
        }
        pipeline_dispatch<Loop>(loop, conn);
        return;
    }
    conn.pipeline_depth = 0;
    conn.http1_pipeline_boundary_owners_settled = false;
    conn.reset_request_receive_buffer();
    conn.transition_to_reading_header(&on_header_received<Loop>);
    if constexpr (requires { loop->process_buffered_tls_input(conn); }) {
        if (loop->process_buffered_tls_input(conn)) return;
    }
    if (!loop->submit_recv(conn) && conn.uses_iouring_tls()) close_conn_if_live(loop, conn);
}

template <typename Loop>
void on_response_body_sent(void* lp, Connection& conn, IoEvent ev) {
    auto* loop = static_cast<Loop*>(lp);

    if (conn.response_read_deadline_post_commit_phase !=
        ResponseReadDeadlinePostCommitPhase::None) {
        const i64 inflight = conn.response_read_deadline_post_commit_inflight_body;
        const i64 completed = conn.response_read_deadline_post_commit_downstream_completed;
        const i64 declared = conn.response_read_deadline_post_commit_declared_body;
        i64 next_completed = completed;
        const bool send_owner_valid = [&]() {
            if constexpr (requires(
                              const Loop* candidate, const Connection& c, const IoEvent& event) {
                              candidate->response_read_deadline_send_completion_is_valid(
                                  c, event, ResponseReadDeadlineSendKind::Body);
                          }) {
                return loop->response_read_deadline_send_completion_is_valid(
                    conn, ev, ResponseReadDeadlineSendKind::Body);
            }
            return false;
        }();
        unsigned inflight_len = 0;
        if (!send_owner_valid || ev.result <= 0 || ev.result != inflight || inflight == 0 ||
            !range_int{inflight}.to(&inflight_len) ||
            conn.response_read_deadline_post_commit_phase !=
                ResponseReadDeadlinePostCommitPhase::BodySend ||
            !response_read_deadline_post_commit_is_stable(conn) ||
            range_int{conn.upstream_send_len}.value() != inflight ||
            !conn.buffered_response_send_range_is_valid(inflight_len) || completed < 0 ||
            declared < 0 || !try_add_to(&next_completed, inflight) || next_completed > declared) {
            loop->close_conn(conn);
            return;
        }
        conn.clear_response_read_deadline_send_owner();
        conn.response_read_deadline_post_commit_downstream_completed = next_completed;
        if constexpr (requires { loop->study_completed_responses; }) {
            TelemetryCounter<u64>::increment(&loop->study_body_sends);
            if (conn.response_read_deadline_buffering == ForwardResponseBufferingMode::Bounded &&
                conn.response_read_deadline_post_commit_declared_body ==
                    range_constant<ResponseBodyChain::kMaxBody>().value() &&
                conn.response_read_deadline_post_commit_downstream_completed ==
                    range_constant<ResponseBodyChain::kMaxBody>().value())
                TelemetryCounter<u64>::increment(&loop->study_completed_responses);
        }
        conn.response_read_deadline_post_commit_inflight_body = 0;
        if (conn.upstream_recv_buf.len() != 0) {
            consume_upstream_sent(conn);
        } else {
            constexpr bool kHasDirectBodyRecv = requires(Loop* candidate, Connection& c) {
                candidate->arm_response_read_direct_body_recv(c);
            };
            const bool recycle_bulk =
                kHasDirectBodyRecv && !conn.tls_active &&
                conn.response_read_deadline_buffering == ForwardResponseBufferingMode::Bounded &&
                conn.response_read_deadline_post_commit_declared_body >
                    range_constant<SlicePool::kBulkSliceSize>().value() &&
                conn.response_read_deadline_post_commit_origin_received <
                    conn.response_read_deadline_post_commit_declared_body;
            conn.response_body_tail.consume(
                inflight, conn.chain_direct_recv_owner.active, recycle_bulk);
            if (!recycle_bulk) conn.response_body_tail.release_recycled();
            conn.upstream_send_len = 0;
        }
        conn.response_read_deadline_post_commit_phase =
            ResponseReadDeadlinePostCommitPhase::WaitingBody;
        if constexpr (requires(Loop* candidate, Connection& c) {
                          candidate->defer_response_read_deadline_body_pump(c);
                      }) {
            loop->defer_response_read_deadline_body_pump(conn);
        } else {
            loop->close_conn(conn);
        }
        return;
    }

    if (ev.result <= 0) {
        loop->close_conn(conn);
        return;
    }

    if (conn.upstream_relay_send_len != 0) {
        // The relayed slice is free again. The next upstream recv is either
        // still armed or has already buffered bytes in the current slice.
        if (range_int{ev.result}.value() != range_int{conn.upstream_relay_send_len}.value()) {
            loop->close_conn(conn);
            return;
        }
        conn.upstream_relay_send_len = 0;
        conn.set_slots(nullptr, nullptr, &on_response_body_recvd<Loop>, nullptr);
        // While the recv is armed its own completion delivers whatever it
        // buffered (the backend may already have copied it this batch).
        if (conn.upstream_recv_armed) return;
        const u32 kBuffered = conn.upstream_recv_buf.len();
        if (kBuffered > 0) {
            IoEvent synth = {conn.id,
                             detail::checked_io_result(kBuffered),
                             0,
                             0,
                             IoEventType::UpstreamRecv,
                             0,
                             0,
                             conn.upstream_episode};
            on_response_body_recvd<Loop>(lp, conn, synth);
        } else if (!loop->submit_recv_upstream(conn)) {
            loop->close_conn(conn);
        }
        return;
    }

    if (conn.response_policy_id != 0 && !strict_response_upload_ready(conn)) {
        loop->close_conn(conn);
        return;
    }

    conn.clear_slots();
    const u32 kRemaining = consume_upstream_sent(conn);

    if constexpr (requires(Loop* candidate, Connection& c) {
                      candidate->start_response_splice(c);
                  }) {
        if (conn.relay_owner.admit_after_prefix) {
            conn.relay_owner.admit_after_prefix = false;
            if (loop->start_response_splice(conn)) return;
            // Pipe setup/SQE admission failed before any byte entered the
            // pipe. Continue through the existing copy path.
        }
    }

    bool body_done = false;
    if (conn.resp_body_mode == BodyMode::ContentLength) {
        body_done = (conn.resp_body_remaining == 0);
    } else if (conn.resp_body_mode == BodyMode::Chunked) {
        body_done = (conn.resp_chunk_parser.state == ChunkedParser::State::Complete);
    }

    if (body_done) {
        proxy_stream_complete<Loop>(loop, conn);
        return;
    }
    if constexpr (requires { loop->upgrade_upstream_recv_to_bulk(conn); })
        loop->upgrade_upstream_recv_to_bulk(conn);

    conn.set_slots(nullptr, nullptr, &on_response_body_recvd<Loop>, nullptr);
    if (throttle_pause_before_pump(loop, conn, kRemaining)) return;
    if (kRemaining > 0) {
        IoEvent synth = {conn.id,
                         detail::checked_io_result(kRemaining),
                         0,
                         0,
                         IoEventType::UpstreamRecv,
                         0,
                         0,
                         conn.upstream_episode};
        on_response_body_recvd<Loop>(lp, conn, synth);
    } else {
        if (!loop->submit_recv_upstream(conn)) loop->close_conn(conn);
    }
}

template <typename Loop>
void handle_early_upstream_recv(Loop* loop, Connection& conn, IoEvent ev, bool send_in_flight) {
    // A generation-owned materialized GET cannot publish an origin response
    // while request 1's Send still owns its recv_buf prefix. This covers both
    // exact and coalesced layouts; only the latter later establishes a stash.
    if (send_in_flight &&
        conn.response_read_deadline_state == ResponseReadDeadlineState::Validated &&
        conn.response_read_deadline_upload.raw_total_length != 0 &&
        response_read_deadline_coalesced_get_phase1_proof_is_stable(
            conn, conn.response_read_deadline_upload)) {
        loop->close_conn(conn);
        return;
    }
    if (ev.result <= 0 && conn.upstream_recv_buf.len() == 0) {
        // EOF/error before any response, possibly before the request send even
        // completed (epoll can deliver a reused socket's FIN/RST while the send is
        // still parked on EPOLLOUT). The request is still in recv_buf, so retry on a
        // fresh connect for idempotent reused requests. Gated on !upstream_send_armed
        // so we never abandon an in-flight io_uring send SQE (its later CQE would be
        // misrouted to the retried connection).
        if (!conn.upstream_send_armed && retry_reused_upstream(loop, conn)) return;
        loop->close_conn(conn);
        return;
    }
    if (ev.result <= 0) {
        conn.on_upstream_send = &on_body_send_with_early_response<Loop>;
        conn.on_upstream_recv = nullptr;
        return;
    }
    HttpResponseParser resp_parser;
    ParsedResponse resp;
    resp.reset();
    resp_parser.reset();
    const ParseStatus kParseStatus =
        resp_parser.parse(conn.upstream_recv_buf.data(), conn.upstream_recv_buf.len(), &resp);
    const bool kCanRearm = !conn.upstream_recv_armed && !send_in_flight;
    if (kParseStatus == ParseStatus::Incomplete) {
        if (kCanRearm) loop->submit_recv_upstream(conn);
        return;
    }
    if (kParseStatus == ParseStatus::Complete && resp.status_code >= 100 &&
        resp.status_code < 200 && resp.status_code != 101) {
        const auto kInterimEnd = range_int{resp_parser.header_end};
        const auto kTotal = range_int{conn.upstream_recv_buf.len()};
        if (kInterimEnd.value() < kTotal.value()) {
            range_int<0> remaining;
            if (remaining.try_set((kTotal - kInterimEnd).value())) {
                const u8* src = conn.upstream_recv_buf.data() + kInterimEnd.index();
                conn.upstream_recv_buf.reset();
                u8* dst = conn.upstream_recv_buf.write_ptr();
                __builtin_memmove(dst, src, remaining.to_u64());
                conn.upstream_recv_buf.commit(remaining.value());
                handle_early_upstream_recv<Loop>(loop, conn, ev, send_in_flight);
                return;
            }
        }
        conn.upstream_recv_buf.reset();
        if (kCanRearm) loop->submit_recv_upstream(conn);
        return;
    }
    conn.on_upstream_send = &on_body_send_with_early_response<Loop>;
    conn.on_upstream_recv = nullptr;
}

template <typename Loop>
void on_body_send_with_early_response(void* lp, Connection& conn, IoEvent ev) {
    auto* loop = static_cast<Loop*>(lp);
    // The body upload is still draining while an early upstream response is buffered;
    // this slot completes the final body chunk send. If that send FAILED the upload
    // is truncated even though the body counters (advanced before submit) may read
    // "complete" — mark it so proxy_upstream_reusable refuses to pool a socket whose
    // request desynced (otherwise the next request would be parsed as leftover body).
    if (ev.result < 0) {
        conn.upstream_request_incomplete = true;
        conn.request_upload_complete = false;
    } else if (request_policy_body_response_domain(conn) && conn.req_initial_send_len > 0 &&
               ev.result == conn.req_initial_send_len &&
               (conn.req_body_mode == BodyMode::None ||
                conn.req_body_mode == BodyMode::ContentLength) &&
               conn.req_body_remaining == 0 && !conn.req_body_streamed) {
        // The send callback is emitted only after the backend has accepted the
        // complete submitted request (both epoll and io_uring enforce full-send
        // semantics). A response CQE may have arrived first, so publish the
        // successful upload here before strict response admission. A partial
        // positive result remains an early response and stays fail-closed.
        conn.request_upload_complete = true;
    }

    reserve_response_mutation_snapshot(conn);
    prepare_early_response_state(conn);
    if (conn.tls_active && conn.req_body_abandoned && conn.tls_recv_overflow_prefix_len != 0) {
        // The overflow prefix belonged to the request upload, which the early
        // response just abandoned. A pending TLS logical-send WANT_READ owner
        // may still need those bytes; otherwise discard them with the same
        // pause/cancel rendezvous used for later abandoned-upload CQEs.
        conn.tls_recv_overflow_prefix_len = 0;
        if constexpr (requires(Loop* candidate, Connection& c) {
                          candidate->tls_ciphertext_send_is_current(c);
                      }) {
            if (conn.tls_pending_on_recv != &tls_resume_pending_send_recv<Loop>)
                if (!tls_discard_abandoned_input<Loop>(loop, conn)) return;
        } else {
            conn.tls_in_buf.reset();
        }
    }
    conn.set_slots(nullptr, nullptr, &on_upstream_response<Loop>, nullptr);

    HttpResponseParser probe;
    ParsedResponse probe_resp;
    probe_resp.reset();
    probe.reset();
    const ParseStatus kParseStatus =
        probe.parse(conn.upstream_recv_buf.data(), conn.upstream_recv_buf.len(), &probe_resp);
    const i32 kSynthResult = (kParseStatus == ParseStatus::Incomplete)
                                 ? 0
                                 : detail::checked_io_result(conn.upstream_recv_buf.len());
    IoEvent synth = {
        conn.id, kSynthResult, 0, 0, IoEventType::UpstreamRecv, 0, 0, conn.upstream_episode};
    on_upstream_response<Loop>(lp, conn, synth);
}

template <typename Loop>
void on_request_body_sent(void* lp, Connection& conn, IoEvent ev) {
    auto* loop = static_cast<Loop*>(lp);

    if (ev.result <= 0) {
        // A streamed body chunk failed to send: the upload is now truncated even
        // though req_body_remaining / the chunk parser were advanced (before this
        // submit) and may read "complete". Mark the upload incomplete so that if an
        // early response was buffered and the socket reaches release_upstream_conn,
        // proxy_upstream_reusable refuses to pool this desynced stream.
        conn.upstream_request_incomplete = true;
        conn.request_upload_complete = false;
        if (conn.upstream_recv_buf.len() > 0) {
            prepare_early_response_state(conn);
            conn.set_slots(nullptr, nullptr, &on_upstream_response<Loop>, nullptr);
            IoEvent synth = {conn.id,
                             detail::checked_io_result(conn.upstream_recv_buf.len()),
                             0,
                             0,
                             IoEventType::UpstreamRecv,
                             0,
                             0,
                             conn.upstream_episode};
            on_upstream_response<Loop>(lp, conn, synth);
            return;
        }
        if (conn.upstream_recv_armed) {
            prepare_early_response_state(conn);
            conn.set_slots(nullptr, nullptr, &on_upstream_response<Loop>, nullptr);
            loop->submit_recv_upstream(conn);
            return;
        }
        if (conn.upstream_fd >= 0 && !conn.h1_tls_upstream) {
            const auto kAvail = range_int{conn.upstream_recv_buf.write_avail()};
            if (kAvail.value() > 0) {
                ssize_t nr;
                do {
                    nr = recv(
                        conn.upstream_fd, conn.upstream_recv_buf.write_ptr(), kAvail.to_u64(), 0);
                } while (nr < 0 && errno == EINTR);
                if (nr > 0) {
                    conn.upstream_recv_buf.commit(nr);
                    prepare_early_response_state(conn);
                    conn.set_slots(nullptr, nullptr, &on_upstream_response<Loop>, nullptr);
                    IoEvent synth = {conn.id,
                                     detail::checked_io_result(nr),
                                     0,
                                     0,
                                     IoEventType::UpstreamRecv,
                                     0,
                                     0,
                                     conn.upstream_episode};
                    on_upstream_response<Loop>(lp, conn, synth);
                    return;
                }
            }
        }
        loop->close_conn(conn);
        return;
    }

    bool body_done = false;
    if (conn.req_body_mode == BodyMode::ContentLength) {
        body_done = (conn.req_body_remaining == 0);
    } else if (conn.req_body_mode == BodyMode::Chunked) {
        body_done = (conn.req_chunk_parser.state == ChunkedParser::State::Complete);
    }

    if (body_done) {
        conn.request_upload_complete = true;
        // A lossy recv CQE may have left successor bytes behind the completed
        // current request. This request is already marked Connection: close;
        // discard the damaged successor instead of stashing it for reuse.
        if (conn.req_body_lossy_successor && conn.recv_buf.len() != 0) conn.recv_buf.reset();
        if (!pipeline_stash(conn)) {
            loop->close_conn(conn);
            return;
        }
        conn.reset_request_receive_buffer();
        // A lossy successor is discarded while the current response is awaited;
        // keep the client recv paused and never re-arm it into a new request.
        if (conn.req_body_lossy_successor) {
            conn.recv_pause_rearm_pending = false;
            if (conn.recv_armed && !conn.recv_pause_cancel_pending &&
                !conn.recv_pause_target_inflight) {
                if constexpr (requires { loop->pause_recv(conn); }) {
                    if (!loop->pause_recv(conn)) {
                        loop->close_conn(conn);
                        return;
                    }
                } else {
                    loop->close_conn(conn);
                    return;
                }
            }
        } else if (conn.recv_paused_for_send) {
            // Undo a recv pause from the upload for a lossless request.
            conn.recv_paused_for_send = false;
            if (!loop->submit_recv(conn)) {
                loop->close_conn(conn);
                return;
            }
        }
        conn.upstream_start_us = monotonic_us();
        if (conn.upstream_recv_buf.len() == 0) conn.upstream_recv_buf.reset();
        conn.set_slots(nullptr, nullptr, &on_upstream_response<Loop>, nullptr);
        if (conn.upstream_recv_buf.len() > 0) {
            IoEvent synth = {conn.id,
                             detail::checked_io_result(conn.upstream_recv_buf.len()),
                             0,
                             0,
                             IoEventType::UpstreamRecv,
                             0,
                             0,
                             conn.upstream_episode};
            on_upstream_response<Loop>(lp, conn, synth);
        } else {
            loop->submit_recv_upstream(conn);
        }
        return;
    }

    // Bytes the downstream recv appended while this chunk was in flight sit behind
    // it in recv_buf: keep them (see continue_request_body).
    continue_request_body<Loop>(loop, conn, conn.req_initial_send_len);
}

template <typename Loop>
void on_early_upstream_recvd(void* lp, Connection& conn, IoEvent ev) {
    auto* loop = static_cast<Loop*>(lp);
    handle_early_upstream_recv<Loop>(loop, conn, ev, false);
    if (conn.on_upstream_send == &on_body_send_with_early_response<Loop>) {
        on_body_send_with_early_response<Loop>(lp, conn, ev);
    }
}

template <typename Loop>
void on_early_upstream_recvd_send_inflight(void* lp, Connection& conn, IoEvent ev) {
    auto* loop = static_cast<Loop*>(lp);
    handle_early_upstream_recv<Loop>(loop, conn, ev, true);
}

template <typename Loop>
void on_request_body_recvd(void* lp, Connection& conn, IoEvent ev) {
    auto* loop = static_cast<Loop*>(lp);

    if (ev.result <= 0) {
        if (ev.result == -ENOBUFS && !ev.provided_ring_empty &&
            preserved_response_drain_owner<Loop>(conn)) {
            conn.reset_request_receive_buffer();
            return;
        }
        // io_uring: the CQE did not fit in recv_buf and its tail was dropped.
        if constexpr (loop_backend_async_io<Loop>() &&
                      requires(Loop* l, Connection& c) { l->pause_recv(c); }) {
            const bool final_body_send_inflight = final_request_body_send_inflight<Loop>(conn);
            if (ev.result == -ENOBUFS && !ev.provided_ring_empty &&
                (conn.request_body_incomplete() || final_body_send_inflight ||
                 completed_request_waiting_response_owner<Loop>(conn))) {
                respond_request_body_overflow<Loop>(loop, conn);
                return;
            }
        }
        loop->close_conn(conn);
        return;
    }

    const auto available = range_int{conn.recv_buf.len()};
    Http1BufferExtent send = available;
    if (conn.req_body_mode == BodyMode::ContentLength) {
        StrLength pending;
        if (!pending.try_set(conn.req_body_remaining)) {
            loop->close_conn(conn);
            return;
        }
        send = available.min(pending);
    } else if (conn.req_body_mode == BodyMode::Chunked) {
        if (scan_request_chunks(conn.req_chunk_parser, conn.recv_buf.data(), available, &send) ==
            ChunkStatus::Error) {
            loop->close_conn(conn);
            return;
        }
    }
    if (!account_request_bytes(conn, send)) {
        loop->close_conn(conn);
        return;
    }
    if (conn.req_body_mode == BodyMode::ContentLength)
        conn.req_body_remaining =
            (range_int{conn.req_body_remaining}.max(range_constant<0>()) - send).value();
    conn.req_initial_send_len = send.value();
    conn.set_slots(nullptr,
                   nullptr,
                   &on_early_upstream_recvd_send_inflight<Loop>,
                   &on_request_body_sent<Loop>);
    if (!loop->submit_send_upstream(conn, conn.recv_buf.data(), send.value())) {
        conn.upstream_request_incomplete = true;
        conn.request_upload_complete = false;
        loop->close_conn(conn);
    }
}

#if RUT_ENABLE_WEBSOCKET
// === WebSocket / Upgrade passthrough: full-duplex byte tunnel ================
// After a 101 the connection runs as a transparent splice with four fixed slots,
// two independent ping-pong loops (read one side → send to the other → re-read):
//   on_recv          = on_ws_client_recv          (client bytes → upstream)
//   on_upstream_send = on_ws_client_to_upstream_sent
//   on_upstream_recv = on_ws_upstream_recv         (upstream bytes → client)
//   on_send          = on_ws_upstream_to_client_sent
// Either side closing tears down both. A stale -ENOBUFS (recv buffer full while
// the paired send drains it) is ignored rather than treated as a close.

#if RUT_ENABLE_WEBSOCKET
// Arm terminate mode at the 101: acquire reassembly and output slices, initialize both
// per-direction inspectors (client->upstream masked, upstream->client unmasked). Returns
// false for an invalid message cap or if slice allocation fails — the caller closes.
template <typename Loop>
bool ws_arm_terminate(Loop* loop, Connection& conn) {
    if constexpr (requires(Loop* lp, Connection& c) { lp->alloc_ws_terminate_bufs(c); }) {
        range_int<1, kWsMaxMessageCapacity + 1> cap;
        if (!cap.try_set(conn.ws_max_message_size)) return false;
        const u64 kCap = cap.to_u64();
        if (!loop->alloc_ws_terminate_bufs(conn)) return false;
        conn.ws_c2u.reset();
        conn.ws_c2u.masked = true;       // client->upstream is client-role on both ends → masked
        conn.ws_c2u.from_client = true;  // this leg is the client→upstream direction
        conn.ws_c2u.max_message_size = kCap;
        conn.ws_c2u.dynamic_output = &conn.ws_handler_output;
        conn.ws_c2u.forward_text = conn.ws_forward_text;
        conn.ws_c2u.close_code = conn.ws_close_code;  // message.close(code) status for this route
        conn.ws_c2u.close_reason = conn.ws_close_reason;
        conn.ws_c2u.reject_fragmented = false;
        conn.ws_u2c.reset();
        conn.ws_u2c.masked = false;       // upstream->client is server-role on both ends → unmasked
        conn.ws_u2c.from_client = false;  // this leg is the upstream→client direction
        conn.ws_u2c.max_message_size = kCap;
        conn.ws_u2c.dynamic_output = &conn.ws_handler_output;
        conn.ws_u2c.forward_text = conn.ws_forward_text;
        conn.ws_u2c.close_code = conn.ws_close_code;
        conn.ws_u2c.close_reason = conn.ws_close_reason;
        conn.ws_u2c.reject_fragmented = false;
        conn.is_ws_terminate = true;
        return true;
    } else {
        return false;
    }
}
#endif

template <typename Loop>
bool ws_pause_client_recv(Loop* loop, Connection& conn) {
    // Prefer the loop-level pause_recv(Connection&): the io_uring loop needs it
    // to set recv_paused_for_send / recv_pause_cancel_pending and cancel the
    // multishot recv on the correct fd. It must be checked BEFORE the backend
    // 2-arg form, because IoUringBackend::pause_recv(i32 fd, u32 conn_id) also
    // binds to `backend.pause_recv(conn.id, true)` via implicit conversions
    // (true→u32), which would pause the wrong conn_id and skip the loop flags.
    // The epoll loop has no pause_recv(Connection&), so it falls through to the
    // backend form with preserve_send_interest=true (unchanged behavior).
    if constexpr (requires(Loop* lp, Connection& c) { lp->pause_recv(c); }) {
        const bool ok = loop->pause_recv(conn);
        return ok;
    } else if constexpr (requires(Loop* lp, u32 conn_id) {
                             lp->backend.pause_recv(conn_id, true);
                             lp->backend.pause_recv(conn_id);
                         }) {
        // epoll-style backend: pause_recv(u32 conn_id, bool preserve=false). The
        // extra 1-arg requirement excludes io_uring's pause_recv(i32 fd, u32
        // conn_id) — which would otherwise bind conn.id as the fd and `true` as
        // conn_id, cancelling the wrong recv (the io_uring loop uses the
        // pause_recv(Connection&) branch above).
        loop->backend.pause_recv(conn.id, true);
    } else if constexpr (requires(Loop* lp, u32 cid) { lp->backend.pause_recv(cid); }) {
        loop->backend.pause_recv(conn.id);
    }
    return true;
}

template <typename Loop>
[[nodiscard]] bool ws_pause_upstream_recv(Loop* loop, Connection& conn) {
    if constexpr (requires(Loop* lp, Connection& c) { lp->pause_upstream_recv_for_send(c); }) {
        return loop->pause_upstream_recv_for_send(conn);
    } else if constexpr (requires(Loop* lp, Connection& c) { lp->pause_upstream_recv(c); }) {
        return loop->pause_upstream_recv(conn);
    } else if constexpr (requires(Loop* lp, u32 cid) { lp->backend.pause_upstream_recv(cid); }) {
        loop->backend.pause_upstream_recv(conn.id);
    }
    return true;
}

template <typename Loop>
bool ws_resume_client_recv(Loop* loop, Connection& conn) {
    conn.recv_paused_for_send = false;
    return loop->submit_recv(conn);
}

// Stop reading from the upstream fd while a close is deferred behind a draining
// send. epoll: drop the read interest (keep a pending send's EPOLLOUT) so a
// level-triggered FIN can't spin. io_uring: cancel the multishot recv so no NEW
// bytes are read after the FIN — otherwise the drain-then-close contract (stop
// reading new data) would be violated and the tunnel would keep relaying.
template <typename Loop>
[[nodiscard]] bool ws_stop_upstream_poll(Loop* loop, Connection& conn) {
    if constexpr (requires(Loop* lp, Connection& c) { lp->ws_unpoll_upstream(c); }) {
        loop->ws_unpoll_upstream(conn);
    } else if constexpr (requires(Loop* lp, Connection& c) { lp->pause_upstream_recv(c); }) {
        return loop->pause_upstream_recv(conn);
    }
    return true;
}

// Symmetric to ws_stop_upstream_poll for the client fd.
template <typename Loop>
[[nodiscard]] bool ws_stop_client_poll(Loop* loop, Connection& conn) {
    if constexpr (requires(Loop* lp, Connection& c) { lp->ws_unpoll_client(c); }) {
        loop->ws_unpoll_client(conn);
    } else if constexpr (requires(Loop* lp, Connection& c) { lp->pause_recv(c); }) {
        return loop->pause_recv(conn);
    }
    return true;
}

// True for backends whose recv eagerly consumes socket data into a provided
// buffer (io_uring): a -ENOBUFS there means the overflow bytes were already read
// from the socket and discarded, so the tunnel cannot recover them by pausing.
// Sync backends (epoll) leave the bytes in the socket, so pausing is safe.
template <typename Loop>
constexpr bool ws_loop_async() {
    return loop_backend_async_io<Loop>();
}

// Bound graceful WebSocket shutdown even when either peer stops reading.
// Reuse the connection's ordinary timer, replacing any idle arm. Refresh it
// only on the first transition into drain/Close, never on later I/O progress.
template <typename Loop>
bool ws_keep_shutdown_deadline(Loop* loop, Connection& conn) {
    if (!conn.ws_shutdown_deadline_armed) return true;
    const u32 kRemaining = ws_shutdown_deadline_remaining(conn, loop->timer.cursor);
    if (kRemaining == 0) {
        loop->close_conn(conn);
        return false;
    }
    loop->timer.refresh(&conn, kRemaining);
    return true;
}

template <typename Loop>
void ws_arm_shutdown_deadline(Loop* loop, Connection& conn) {
    if (conn.ws_shutdown_deadline_armed) return;
    conn.ws_shutdown_deadline_armed = true;
    conn.ws_shutdown_started_tick = loop->timer.cursor;
    // Preserve an already-armed coarse throttle wake. A precise throttle timer
    // has detached the wheel node, so it needs no extra one-second wake here.
    const u32 kInitialDelay =
        conn.throttle_paused && !conn.timer_node.empty() ? 1 : kWsShutdownDrainTimeoutSeconds;
    loop->timer.refresh(&conn, kInitialDelay);
}

template <typename Loop>
bool ws_handle_timer_tick(Loop* loop, Connection& conn) {
    if (const Http2Conn* h2 = resolve_h2(loop, conn); h2 && h2->grpc.websocket_http1_downstream)
        return false;
    if (conn.ws_shutdown_deadline_armed) {
        const u32 kRemaining = ws_shutdown_deadline_remaining(conn, loop->timer.cursor);
        if (kRemaining == 0) {
            loop->close_conn(conn);
            return true;
        }
        loop->timer.refresh(&conn, kRemaining);
        if (conn.throttle_paused) throttle_resume<Loop>(loop, conn);
        return true;
    }
    if (conn.is_ws_tunnel || conn.is_ws_terminate) {
        if (conn.throttle_paused) throttle_resume<Loop>(loop, conn);
        return true;
    }
    return false;
}

// Closing controls use the sender's own send slot. Application data is
// discarded without callbacks; the ordinary fixed shutdown deadline bounds
// peers that keep sending data or withhold their Close acknowledgement.
template <bool FromClient, typename Loop>
bool ws_receive_closing(Loop* loop, Connection& conn) {
    auto& input = FromClient ? conn.recv_buf : conn.upstream_recv_buf;
    auto& inspector = FromClient ? conn.ws_c2u : conn.ws_u2c;
    bool& received = FromClient ? conn.ws_close_client_received : conn.ws_close_upstream_received;
    const bool kEof = FromClient ? conn.ws_client_eof : conn.ws_upstream_eof;
    auto consume = [&](i64 count) {
        if constexpr (FromClient)
            conn.consume_request_receive_buffer(count);
        else
            input.consume(count);
    };
    if (!received && input.len() != 0) {
        u8 ping[kWsMaxControlPayload];
        i64 ping_len = 0, consumed = 0;
        const WsClosingRead kStatus = ws_read_closing(inspector,
                                                      input.data(),
                                                      input.len(),
                                                      ping,
                                                      &ping_len,
                                                      &consumed,
                                                      conn.ws_receive_compressed(FromClient));
        if (kStatus == WsClosingRead::Error) return false;
        consume(consumed);
        if (kStatus == WsClosingRead::Close && !conn.ws_record_peer_close(FromClient, inspector))
            return false;
        if (kStatus == WsClosingRead::Ping) {
            u8* frame = FromClient ? conn.ws_close_frame_client : conn.ws_close_frame_upstream;
            u64& rng = FromClient ? conn.ws_u2c.mask_rng : conn.ws_c2u.mask_rng;
            const i64 kFrameSize = ws_emit_pong_frame(
                frame, sizeof(conn.ws_close_frame_client), !FromClient, rng, ping, ping_len);
            if (kFrameSize <= 0) return false;
            if constexpr (FromClient) {
                if (!client_send(loop, conn, frame, kFrameSize)) return false;
                conn.ws_upstream_send_pending = true;
            } else {
                if (!loop->submit_send_upstream(conn, frame, kFrameSize)) return false;
                conn.ws_client_send_pending = true;
            }
            return true;
        }
    }
    if (received || kEof) {
        consume(input.len());  // trailing bytes cannot create more application events
        if constexpr (FromClient)
            return ws_stop_client_poll(loop, conn);
        else
            return ws_stop_upstream_poll(loop, conn);
    }
    return true;
}

// Local TLS alert ciphertext has drained before FIN. This operation owns no
// application plaintext; keep it separate from ordinary TLS logical sends.
template <typename Loop>
bool ws_finish_tls_shutdown(Loop* loop, Connection& conn) {
    if constexpr (requires {
                      loop->grpc_upstreams;
                      loop->pool.alloc_bulk_lease();
                      loop->upstream_release(u16{});
                  }) {
        if (const Http2Conn* h2 = resolve_h2(loop, conn);
            h2 && (h2->grpc.websocket_http1 || h2->grpc.websocket_http1_downstream))
            return h2ws_h1_tls_finished(loop, conn);
    }
    conn.ws_tls_shutdown_pending = false;
    conn.ws_tls_shutdown_need_read = false;
    conn.ws_upstream_send_pending = false;
    conn.on_send = nullptr;
    if (!loop->end_ws_client_stream(conn)) return false;
    conn.ws_client_write_shutdown = true;
    return true;
}

template <typename Loop>
void on_ws_tls_shutdown_sent(void* lp, Connection& conn, IoEvent ev) {
    auto* loop = static_cast<Loop*>(lp);
    if (!conn.ws_tls_shutdown_pending || ev.result <= 0 || !ws_finish_tls_shutdown(loop, conn) ||
        !ws_drive_close(loop, conn))
        close_conn_if_live(loop, conn);
}

// Submit each Close once its slot is idle, retain both send owners through
// completion, and then receive peer acknowledgements independently. A completed
// downstream handshake sends FIN immediately; upstream acknowledgement can still
// arrive before the ordinary shared retirement path releases either fd/slot.
template <typename Loop>
bool ws_drive_close(Loop* loop, Connection& conn) {
    if constexpr (requires {
                      loop->grpc_upstreams;
                      loop->pool.alloc_bulk_lease();
                      loop->upstream_release(u16{});
                  }) {
        const Http2Conn* h2 = resolve_h2(loop, conn);
        if (h2 && h2->grpc.websocket_http1_downstream) {
            h1ws_h2_received<Loop>(loop, conn, {conn.id, 1, 0, 0, IoEventType::Recv, 0});
            return true;
        }
        if (h2 && h2->grpc.websocket_http1) {
            h2ws_h1_drive(loop, conn);
            return true;
        }
    }
    if (conn.ws_close_client_need && !conn.ws_upstream_send_pending) {
        const i64 kFrameSize = ws_emit_close_payload(conn.ws_close_frame_client,
                                                     sizeof(conn.ws_close_frame_client),
                                                     false,
                                                     conn.ws_u2c.mask_rng,
                                                     conn.ws_close_payload);
        if (kFrameSize <= 0 || !client_send(loop, conn, conn.ws_close_frame_client, kFrameSize))
            return false;
        conn.ws_upstream_send_pending = true;
        conn.ws_close_client_need = false;
        conn.ws_close_client_inflight = true;
    }
    if (conn.ws_close_upstream_need && !conn.ws_client_send_pending) {
        const i64 kFrameSize = ws_emit_close_payload(conn.ws_close_frame_upstream,
                                                     sizeof(conn.ws_close_frame_upstream),
                                                     true,
                                                     conn.ws_c2u.mask_rng,
                                                     conn.ws_close_payload);
        if (kFrameSize <= 0 ||
            !loop->submit_send_upstream(conn, conn.ws_close_frame_upstream, kFrameSize))
            return false;
        conn.ws_client_send_pending = true;
        conn.ws_close_upstream_need = false;
        conn.ws_close_upstream_inflight = true;
    }
    // Terminate-mode sends own separate output storage. Retire their parsed
    // receive prefixes now, so one leg's blocked write cannot hold the other
    // leg's acknowledgement behind already-inspected bytes. No send buffer is
    // compacted or reused, and later completions see a zero consumed prefix.
    conn.consume_request_receive_buffer(conn.ws_c2u_consumed);
    conn.ws_c2u_consumed = 0;
    conn.upstream_recv_buf.consume(conn.ws_u2c_consumed);
    conn.ws_u2c_consumed = 0;
    if (!conn.ws_upstream_send_pending && !ws_receive_closing<true>(loop, conn)) return false;
    if (!conn.ws_client_send_pending && !ws_receive_closing<false>(loop, conn)) return false;
    const bool kClientDone = conn.ws_close_client_received || conn.ws_client_eof;
    const bool kUpstreamDone = conn.ws_close_upstream_received || conn.ws_upstream_eof;
    if (conn.ws_close_client_sent && kClientDone && !conn.ws_upstream_send_pending &&
        !conn.ws_client_write_shutdown) {
        if (conn.tls_active) {
            conn.ws_tls_shutdown_pending = true;
            conn.ws_upstream_send_pending = true;
            conn.on_send = &on_ws_tls_shutdown_sent<Loop>;
            if (!loop->submit_ws_tls_shutdown(conn)) return false;
        } else {
            if (!loop->end_ws_client_stream(conn)) return false;
            conn.ws_client_write_shutdown = true;
        }
    }
    if (conn.ws_close_client_sent && conn.ws_close_upstream_sent && kClientDone && kUpstreamDone &&
        !conn.ws_client_send_pending && !conn.ws_upstream_send_pending) {
        conn.ws_close_handshake_complete =
            conn.ws_close_client_received && conn.ws_close_upstream_received;
        close_conn_if_live(loop, conn);
        return true;
    }
    // Closing controls reply to their sender, so this phase backpressures the
    // receive on its own send slot rather than the opposite forwarding slot.
    if (conn.ws_tls_shutdown_pending && conn.ws_tls_shutdown_need_read) {
        if (!ws_resume_client_recv(loop, conn)) return false;
    } else if (kClientDone || conn.ws_upstream_send_pending) {
        if (!conn.recv_paused_for_send && !ws_pause_client_recv(loop, conn)) return false;
    } else if (!ws_resume_client_recv(loop, conn)) {
        return false;
    }
    if (kUpstreamDone || conn.ws_client_send_pending) {
        if (!conn.upstream_recv_paused_for_send && !ws_pause_upstream_recv(loop, conn))
            return false;
    } else {
        conn.upstream_recv_paused_for_send = false;
        if (!loop->submit_recv_upstream(conn)) return false;
    }
    return true;
}

template <typename Loop>
bool ws_try_send_client_to_upstream(Loop* loop, Connection& conn) {
#if RUT_ENABLE_WEBSOCKET
    if (conn.ws_closing) return ws_drive_close(loop, conn);
#endif
    if (conn.recv_buf.len() == 0) {
        // Another completion in this CQ batch may already have inspected the
        // bytes copied for this terminal recv. Its callback must still restore
        // the bounded receive owner even though no application input remains.
        if (conn.is_ws_terminate && !conn.ws_client_send_pending && !conn.ws_client_eof &&
            !conn.ws_upstream_eof)
            return ws_resume_client_recv(loop, conn);
        return true;
    }
    if (conn.ws_client_send_pending) return ws_pause_client_recv(loop, conn);
#if RUT_ENABLE_WEBSOCKET
    if (conn.is_ws_terminate) {
        // Reassemble and inspect frames into a separate output slice. Keep the input
        // until the send drains, then consume the parsed prefix and retain any tail.
        range_int<1, kWsMaxMessageCapacity + 1> message_cap;
        if (!message_cap.try_set(conn.ws_max_message_size)) return false;
        i64 consumed = 0, produced = 0;
        const WsInspectStatus st = conn.ws_inspect_direction(true,
                                                             conn.recv_buf.data(),
                                                             conn.recv_buf.len(),
                                                             conn.ws_buffer_capacity(),
                                                             message_cap.value(),
                                                             &conn,
                                                             &consumed,
                                                             &produced);
        if (conn.ws_c2u.received_close && !conn.ws_record_peer_close(true, conn.ws_c2u))
            return false;
        if (st == WsInspectStatus::Error) return false;  // caller closes
        if (produced > 0) {
            conn.ws_c2u_consumed = consumed;
            if (st == WsInspectStatus::Close) {
                // The produced send carries the Close to the upstream; the client must get a
                // Close back too (handshake). Start the upstream slot in-flight + queue the
                // client echo, then await both peers. The echo carries the code the
                // inspector resolved, preserving a peer status/reason or handler policy.
                conn.ws_closing = true;
                ws_arm_shutdown_deadline(loop, conn);
                conn.ws_close_upstream_inflight = true;
                conn.ws_close_client_need = true;
                if (!conn.ws_close_payload.assign(conn.ws_c2u.echo_close_code,
                                                  conn.ws_c2u.echo_close_reason()))
                    return false;
            }
            if (!loop->submit_send_upstream(conn, conn.ws_c2u_out.data(), produced)) return false;
            conn.ws_client_send_pending = true;
            conn.ws_client_send_len = produced;
            if (conn.ws_closing)
                return ws_drive_close(loop, conn);  // send the client echo now if idle
            return ws_pause_client_recv(loop, conn);
        }
        // Nothing to forward yet (partial frame) or every message was dropped: discard the
        // consumed bytes and keep receiving the rest of the next frame. We didn't pause, so
        // a sync (epoll, one-shot) recv must be re-armed; an async multishot recv stays
        // armed UNLESS this was its terminal completion (recv_armed cleared) — re-arm then.
        if (consumed > 0) conn.consume_request_receive_buffer(consumed);
        if (st == WsInspectStatus::Close) return false;  // caller closes
        if ((conn.ws_client_eof || conn.ws_upstream_eof)) {
            // Peer FIN'd and the drain stops new reads, so a leftover partial frame can
            // never complete — drop it so ws_close_if_drained (which needs an empty buffer)
            // can tear down, instead of a partial-frame-then-FIN wedging the tunnel open.
            conn.consume_request_receive_buffer(conn.recv_buf.len());
            return true;
        }
        if constexpr (ws_loop_async<Loop>()) {
            // If a pre-tunnel recv cancel is still in flight, recv_armed is still true but
            // the cancel will clear it — mark a deferred re-arm so its completion re-arms,
            // otherwise a zero-output (dropped/partial) first frame strands the client recv.
            if (conn.recv_pause_cancel_pending) conn.recv_pause_rearm_pending = true;
            if (!conn.recv_armed) return ws_resume_client_recv(loop, conn);
        } else {
            return ws_resume_client_recv(loop, conn);
        }
        return true;
    }
#endif
    const u32 kSendLen = conn.recv_buf.len();
    if (!loop->submit_send_upstream(conn, conn.recv_buf.data(), kSendLen)) return false;
    conn.ws_client_send_pending = true;
    conn.ws_client_send_len = kSendLen;
    return ws_pause_client_recv(loop, conn);
}

template <typename Loop>
bool ws_try_send_upstream_to_client(Loop* loop, Connection& conn) {
#if RUT_ENABLE_WEBSOCKET
    if (conn.ws_closing) return ws_drive_close(loop, conn);
#endif
    if (conn.upstream_recv_buf.len() == 0) {
        if (conn.is_ws_terminate && !conn.ws_upstream_send_pending && !conn.ws_client_eof &&
            !conn.ws_upstream_eof) {
            conn.upstream_recv_paused_for_send = false;
            return loop->submit_recv_upstream(conn);
        }
        return true;
    }
    if (conn.ws_upstream_send_pending) {
        return ws_pause_upstream_recv(loop, conn);
    }
#if RUT_ENABLE_WEBSOCKET
    if (conn.is_ws_terminate) {
        // Mirror of the client->upstream terminate path, on upstream_recv_buf. Frames here
        // are unmasked (server role). @throttle pacing is intentionally bypassed in
        // terminate mode: a throttle park would re-enter this function and re-inspect the
        // same (already advanced) reassembler state — terminate + @throttle is a later
        // combination.
        range_int<1, kWsMaxMessageCapacity + 1> message_cap;
        if (!message_cap.try_set(conn.ws_max_message_size)) return false;
        i64 consumed = 0, produced = 0;
        const WsInspectStatus st = conn.ws_inspect_direction(false,
                                                             conn.upstream_recv_buf.data(),
                                                             conn.upstream_recv_buf.len(),
                                                             conn.ws_buffer_capacity(),
                                                             message_cap.value(),
                                                             &conn,
                                                             &consumed,
                                                             &produced);
        if (conn.ws_u2c.received_close && !conn.ws_record_peer_close(false, conn.ws_u2c))
            return false;
        if (st == WsInspectStatus::Error) return false;
        if (produced > 0) {
            conn.ws_u2c_consumed = consumed;
            if (st == WsInspectStatus::Close) {
                // The produced send carries the Close to the client; the upstream must get a
                // Close back too. Start the client slot in-flight + queue the upstream echo,
                // carrying the status/reason the inspector resolved.
                conn.ws_closing = true;
                ws_arm_shutdown_deadline(loop, conn);
                conn.ws_close_client_inflight = true;
                conn.ws_close_upstream_need = true;
                if (!conn.ws_close_payload.assign(conn.ws_u2c.echo_close_code,
                                                  conn.ws_u2c.echo_close_reason()))
                    return false;
            }
            if (!client_send(loop, conn, conn.ws_u2c_out.data(), produced)) return false;
            conn.ws_upstream_send_pending = true;
            conn.ws_upstream_send_len = produced;
            if (conn.ws_closing)
                return ws_drive_close(loop, conn);  // send the upstream echo now if idle
            return ws_pause_upstream_recv(loop, conn);
        }
        if (consumed > 0) conn.upstream_recv_buf.consume(consumed);
        if (st == WsInspectStatus::Close) return false;
        if ((conn.ws_client_eof ||
             conn.ws_upstream_eof)) {  // drain can't complete a partial frame — drop it so we close
            conn.upstream_recv_buf.consume(conn.upstream_recv_buf.len());
            return true;
        }
        // Sync (epoll): re-arm the one-shot upstream recv. Async: re-arm only if the
        // terminal multishot completion cleared upstream_recv_armed.
        if constexpr (ws_loop_async<Loop>()) {
            // A pre-tunnel upstream recv cancel in flight will clear upstream_recv_armed —
            // mark a deferred re-arm so its completion re-arms (a zero-output early backend
            // frame coalesced with the 101 would otherwise stop further backend reads).
            if (conn.upstream_recv_pause_cancel_pending)
                conn.upstream_recv_pause_rearm_pending = true;
            if (!conn.upstream_recv_armed) {
                conn.upstream_recv_paused_for_send = false;
                return loop->submit_recv_upstream(conn);
            }
        } else {
            conn.upstream_recv_paused_for_send = false;
            return loop->submit_recv_upstream(conn);
        }
        return true;
    }
#endif
    const u32 kSendLen = conn.upstream_recv_buf.len();
    if (throttle_pause_before_pump(loop, conn, kSendLen)) return true;
    if (!client_send(loop, conn, conn.upstream_recv_buf.data(), kSendLen)) return false;
    conn.ws_upstream_send_pending = true;
    conn.ws_upstream_send_len = kSendLen;
    return ws_pause_upstream_recv(loop, conn);
}

// nginx-style drain-then-close. Once either peer half-closes (TCP FIN), the
// tunnel stops reading NEW data but flushes all in-flight/buffered bytes in BOTH
// directions before tearing down — never truncating data, and never relaying
// new data after the FIN (WebSocket shutdown is an application-level Close-frame
// handshake, not a TCP half-close). See DESIGN.md §"WebSocket tunnel teardown".
inline bool ws_draining(const Connection& conn) {
    return conn.ws_client_eof || conn.ws_upstream_eof;
}

template <typename Loop>
void ws_close_if_drained(Loop* loop, Connection& conn) {
    if (!conn.ws_client_send_pending && !conn.ws_upstream_send_pending &&
        conn.recv_buf.len() == 0 && conn.upstream_recv_buf.len() == 0) {
        close_conn_if_live(loop, conn);
    }
}

// Flush both directions: kick a send wherever bytes are buffered but no send is
// in flight, then quiesce both fds — stop new reads (so a level-triggered FIN
// can't spin) while preserving any pending send's EPOLLOUT so it still drains.
template <typename Loop>
bool ws_drain_pump(Loop* loop, Connection& conn) {
    ws_arm_shutdown_deadline(loop, conn);
    if (!conn.ws_client_send_pending && conn.recv_buf.len() > 0)
        if (!ws_try_send_client_to_upstream(loop, conn)) return false;
    if (!conn.ws_upstream_send_pending && conn.upstream_recv_buf.len() > 0)
        if (!ws_try_send_upstream_to_client(loop, conn)) return false;
    return ws_stop_client_poll(loop, conn) && ws_stop_upstream_poll(loop, conn);
}

template <typename Loop>
void on_ws_client_recv(void* lp, Connection& conn, IoEvent ev) {
    auto* loop = static_cast<Loop*>(lp);
    if (ev.result == -ENOBUFS) {
        if constexpr (ws_loop_async<Loop>()) {
            // io_uring already consumed the socket data into its provided buffer
            // and discarded what didn't fit (IoUringBackend::wait), so pausing
            // would forward a corrupted stream. Fail closed instead.
            close_conn_if_live(loop, conn);
            return;
        }
        // recv_buf full while the paired client→upstream send drains it. On
        // level-triggered epoll the client fd stays readable, so a bare return
        // busy-loops; pause this direction (resumed by the send callback's
        // reset + submit_recv). State-aware like on_response_body_recvd: only
        // pause when truly full — a non-full -ENOBUFS is a stale completion.
        if (conn.recv_buf.write_avail() == 0) {
            if (!ws_pause_client_recv(loop, conn)) close_conn_if_live(loop, conn);
        }
        return;
    }
    if (ev.result < 0) {
        close_conn_if_live(loop, conn);  // hard error (e.g. ECONNRESET): not a clean FIN
        return;
    }
    if (ev.result == 0) {
        // Client half-closed (clean FIN). Enter drain mode: flush both directions'
        // buffered/in-flight bytes, then tear down once everything has drained.
        conn.ws_client_eof = true;
#if RUT_ENABLE_WEBSOCKET
        if (conn.ws_closing) {
            if (!ws_drive_close(loop, conn)) close_conn_if_live(loop, conn);
            return;
        }
#endif
        if (!ws_drain_pump(loop, conn)) {
            close_conn_if_live(loop, conn);
            return;
        }
        ws_close_if_drained(loop, conn);
        return;
    }
    if (!ws_try_send_client_to_upstream(loop, conn)) close_conn_if_live(loop, conn);
}

template <typename Loop>
void on_ws_client_to_upstream_sent(void* lp, Connection& conn, IoEvent ev) {
    auto* loop = static_cast<Loop*>(lp);
    conn.ws_client_send_pending = false;
    if (ev.result <= 0) {
        close_conn_if_live(loop, conn);
        return;
    }
#if RUT_ENABLE_WEBSOCKET
    if (conn.is_ws_terminate) {
        // Drop the consumed prefix (the re-framed output we just sent + any dropped
        // frames), keeping the partial trailing frame at the front for the next read.
        conn.consume_request_receive_buffer(conn.ws_c2u_consumed);
        conn.ws_c2u_consumed = 0;
        conn.ws_client_send_len = 0;
        if (conn.ws_closing) {  // a Close drained on the upstream slot — advance the handshake
            if (conn.ws_close_upstream_inflight) conn.ws_close_upstream_sent = true;
            conn.ws_close_upstream_inflight = false;
            if (!ws_drive_close(loop, conn)) close_conn_if_live(loop, conn);
            return;
        }
        if (ws_draining(conn)) {
            if (!ws_drain_pump(loop, conn)) {
                close_conn_if_live(loop, conn);
                return;
            }
            ws_close_if_drained(loop, conn);
            return;
        }
        // Bytes can race into recv_buf while the send was in flight (the recv pause is
        // best-effort): re-inspect them now so an already-complete frame isn't stranded
        // until the client sends more. The send is done, so clear the pause first — if the
        // re-inspection produces nothing (a dropped/partial frame) it re-arms rather than
        // sending, and a stale recv_paused_for_send would mis-handle the next completion;
        // ws_try_send re-sets it via ws_pause_client_recv if it does send.
        conn.recv_paused_for_send = false;
        if (conn.recv_buf.len() > 0) {
            if (!ws_try_send_client_to_upstream(loop, conn)) {
                close_conn_if_live(loop, conn);
                return;
            }
            if constexpr (requires(Loop* candidate, Connection& c) {
                              candidate->process_buffered_tls_input(c);
                          }) {
                // A control send can park a partially decrypted TLS record.
                // Its ciphertext was already received, so arming the socket
                // alone cannot resume it. This completion runs outside the
                // TLS decrypt callback; return immediately after driving it.
                if (conn.fd >= 0 && !conn.ws_client_send_pending)
                    loop->process_buffered_tls_input(conn);
            }
            return;
        }
        // Resume client recv (paused for this send), and pump the opposite direction.
        if (!ws_resume_client_recv(loop, conn) || !ws_try_send_upstream_to_client(loop, conn)) {
            close_conn_if_live(loop, conn);
            return;
        }
        if constexpr (requires(Loop* candidate, Connection& c) {
                          candidate->process_buffered_tls_input(c);
                      }) {
            if (conn.fd >= 0 && !conn.ws_client_send_pending)
                loop->process_buffered_tls_input(conn);
        }
        return;
    }
#endif
    conn.consume_request_receive_buffer(conn.ws_client_send_len);
    conn.ws_client_send_len = 0;
    if (ws_draining(conn)) {
        // Keep flushing both directions; close once everything has drained.
        if (!ws_drain_pump(loop, conn)) {
            close_conn_if_live(loop, conn);
            return;
        }
        ws_close_if_drained(loop, conn);
        return;
    }
    if (conn.recv_buf.len() > 0) {
        if (!ws_try_send_client_to_upstream(loop, conn)) close_conn_if_live(loop, conn);
        return;
    }
    if (!ws_resume_client_recv(loop, conn) || !ws_try_send_upstream_to_client(loop, conn))
        close_conn_if_live(loop, conn);
}

template <typename Loop>
void on_ws_upstream_recv(void* lp, Connection& conn, IoEvent ev) {
    auto* loop = static_cast<Loop*>(lp);
    if (ev.result == -ENOBUFS) {
        if constexpr (ws_loop_async<Loop>()) {
            close_conn_if_live(loop, conn);  // overflow discarded by io_uring (see above)
            return;
        }
        // upstream_recv_buf full while the paired upstream→client send drains it
        // (see on_ws_client_recv). Pause the upstream direction when truly full.
        if (conn.upstream_recv_buf.write_avail() == 0) {
            if (!ws_pause_upstream_recv(loop, conn)) close_conn_if_live(loop, conn);
        }
        return;
    }
    if (ev.result < 0) {
        close_conn_if_live(loop, conn);  // hard error (e.g. ECONNRESET): not a clean FIN
        return;
    }
    if (ev.result == 0) {
        // Backend half-closed (clean FIN). Mirror on_ws_client_recv: drain both
        // directions, then tear down once everything has flushed.
        conn.ws_upstream_eof = true;
#if RUT_ENABLE_WEBSOCKET
        if (conn.ws_closing) {
            if (!ws_drive_close(loop, conn)) close_conn_if_live(loop, conn);
            return;
        }
#endif
        if (!ws_drain_pump(loop, conn)) {
            close_conn_if_live(loop, conn);
            return;
        }
        ws_close_if_drained(loop, conn);
        return;
    }
    if (!ws_try_send_upstream_to_client(loop, conn)) close_conn_if_live(loop, conn);
}

template <typename Loop>
void on_ws_upstream_to_client_sent(void* lp, Connection& conn, IoEvent ev) {
    auto* loop = static_cast<Loop*>(lp);
    conn.ws_upstream_send_pending = false;
    if (ev.result <= 0) {
        close_conn_if_live(loop, conn);
        return;
    }
#if RUT_ENABLE_WEBSOCKET
    if (conn.is_ws_terminate) {
        conn.upstream_recv_buf.consume(conn.ws_u2c_consumed);
        conn.ws_u2c_consumed = 0;
        conn.ws_upstream_send_len = 0;
        if (conn.ws_closing) {  // a Close drained on the client slot — advance the handshake
            if (conn.ws_close_client_inflight) conn.ws_close_client_sent = true;
            conn.ws_close_client_inflight = false;
            if (!ws_drive_close(loop, conn)) close_conn_if_live(loop, conn);
            return;
        }
        if (conn.ws_pre_tunnel_upstream_closed) conn.ws_upstream_eof = true;
        if (ws_draining(conn)) {
            if (!ws_drain_pump(loop, conn)) {
                close_conn_if_live(loop, conn);
                return;
            }
            ws_close_if_drained(loop, conn);
            return;
        }
        // Re-inspect bytes that raced into upstream_recv_buf during the send before
        // re-arming (a complete frame mustn't wait for the next backend read). Clear the
        // pause first so a zero-output re-inspection that re-arms doesn't leave it stale.
        conn.upstream_recv_paused_for_send = false;
        if (conn.upstream_recv_buf.len() > 0) {
            if (!ws_try_send_upstream_to_client(loop, conn)) close_conn_if_live(loop, conn);
            return;
        }
        if (!loop->submit_recv_upstream(conn)) {  // re-arm upstream->client direction
            close_conn_if_live(loop, conn);
            return;
        }
        if (!ws_try_send_client_to_upstream(loop, conn)) close_conn_if_live(loop, conn);
        return;
    }
#endif
    conn.upstream_recv_buf.consume(conn.ws_upstream_send_len);
    conn.ws_upstream_send_len = 0;
    if (conn.ws_pre_tunnel_upstream_closed) {
        // Backend closed during the 101 drain: enter drain mode so a still-pending
        // or buffered client→upstream send (post-upgrade bytes) flushes before the
        // tunnel tears down, instead of being truncated.
        conn.ws_upstream_eof = true;
    }
    if (ws_draining(conn)) {
        if (!ws_drain_pump(loop, conn)) {
            close_conn_if_live(loop, conn);
            return;
        }
        ws_close_if_drained(loop, conn);
        return;
    }
    if (conn.upstream_recv_buf.len() > 0) {
        if (!ws_try_send_upstream_to_client(loop, conn)) close_conn_if_live(loop, conn);
        return;
    }
    conn.upstream_recv_paused_for_send = false;
    if (!loop->submit_recv_upstream(conn)) {  // re-arm upstream→client direction
        close_conn_if_live(loop, conn);
        return;
    }
    if (!ws_try_send_client_to_upstream(loop, conn)) close_conn_if_live(loop, conn);
}

template <typename Loop>
void on_ws_pre_tunnel_upstream_recv(void* lp, Connection& conn, IoEvent ev) {
    auto* loop = static_cast<Loop*>(lp);
    if (ev.result == -ENOBUFS) {
        if constexpr (ws_loop_async<Loop>()) {
            close_conn_if_live(loop, conn);  // overflow discarded by io_uring
            return;
        }
        if (conn.upstream_recv_buf.write_avail() == 0) {
            if (!ws_pause_upstream_recv(loop, conn)) close_conn_if_live(loop, conn);
        }
        return;
    }
    if (ev.result < 0) {
        // Hard error (e.g. ECONNRESET): the stream is not cleanly half-closed —
        // don't advertise a successful upgrade. Close immediately.
        close_conn_if_live(loop, conn);
        return;
    }
    if (ev.result == 0) {
        conn.ws_pre_tunnel_upstream_closed = true;
        // Stop polling the hung-up upstream fd so a slow 101 drain to the client
        // doesn't spin the level-triggered loop on redelivered EPOLLHUP. The fd
        // is still ::closed by close_conn once the tunnel is entered/torn down.
        if (!ws_stop_upstream_poll(loop, conn)) close_conn_if_live(loop, conn);
        return;
    }
    if (!ws_pause_upstream_recv(loop, conn)) close_conn_if_live(loop, conn);
}

// The 101 (and any bytes the backend already sent) has been forwarded to the
// client; switch into tunnel mode and arm both directions.
template <typename Loop>
void on_ws_101_sent(void* lp, Connection& conn, IoEvent ev) {
    auto* loop = static_cast<Loop*>(lp);
    if (ev.result <= 0) {
        close_conn_if_live(loop, conn);
        return;
    }
#if RUT_ENABLE_WEBSOCKET
    if (conn.is_ws_terminate_route) {
        if (conn.ws_handshake_phase != WsHandshakePhase::Validated ||
            conn.ws_handshake_slice.empty() || !conn.req_wants_upgrade ||
            !conn.req_upgrade_is_websocket || !conn.resp_upgrade_is_websocket ||
            !ws_retire_handshake_storage(loop, conn) || !ws_arm_terminate(loop, conn)) {
            close_conn_if_live(loop, conn);
            return;
        }
    }
#endif
    conn.is_ws_tunnel = true;
    conn.ws_client_send_pending = false;
    conn.ws_upstream_send_pending = false;
    conn.ws_client_send_len = 0;
    conn.ws_upstream_send_len = 0;
#if RUT_ENABLE_WEBSOCKET
    // Terminate-mode eligibility is checked before the 101 is sent and again
    // above as a defensive callback boundary. Never downgrade a terminate route
    // to the opaque tunnel.
#endif
    if (conn.pipeline_stash_len > 0) {
        // Recover the stashed post-upgrade bytes into recv_buf. If they (plus any
        // bytes already read) don't fit, fail closed rather than truncate the
        // tunnel stream.
        if (pipeline_recover(conn, /*count_transition=*/false) !=
            PipelineTransitionResult::Advanced) {
            close_conn_if_live(loop, conn);
            return;
        }
    }
    // Log only the upgrade request itself: if the client coalesced its first
    // WebSocket bytes with the request, req_size captured the whole recv_buf, so
    // the access-log request size would depend on packet framing. Trim to the
    // parsed header length (an upgrade request has no body).
    if (conn.req_header_end > 0) {
        const u32 kHeaderLength =
            conn.ws_client_header_len ? conn.ws_client_header_len : conn.req_header_end;
        conn.downstream_req_size = kHeaderLength;
        conn.req_size = kHeaderLength;
    }
    on_request_complete(loop, conn, conn.resp_status, conn.ws_upgrade_sent_len);
    // The HTTP request is complete at the 101: release the upstream max_inflight
    // slot now so a long-lived tunnel doesn't hold an in-flight request slot for
    // its whole lifetime and shed later requests with 503.
    release_upstream_slot(loop, conn);
    loop->epoch_leave();
    u32 kRemaining = conn.upstream_recv_buf.len();
    if (kRemaining >= conn.ws_upgrade_response_len) {
        conn.upstream_send_len = conn.ws_upgrade_response_len;
        kRemaining = consume_upstream_sent(conn);
    } else {
        conn.upstream_send_len = 0;
    }
    conn.set_slots(&on_ws_client_recv<Loop>,
                   &on_ws_upstream_to_client_sent<Loop>,
                   &on_ws_upstream_recv<Loop>,
                   &on_ws_client_to_upstream_sent<Loop>);
    conn.upstream_recv_paused_for_send = false;
    if (conn.is_ws_terminate && !conn.ws_session_started) {
        conn.ws_session_started = true;
        const WsFrameAction kAction =
            conn.ws_open_handler ? conn.ws_open_handler(&conn, WsOpcode::Text, nullptr, 0, true)
                                 : WsFrameAction::Drop;
        if (kAction == WsFrameAction::Close || kAction == WsFrameAction::CloseDynamic) {
            const WsHandlerOutput& output = conn.ws_handler_output;
            const u16 kCode =
                kAction == WsFrameAction::CloseDynamic ? output.close_code : conn.ws_close_code;
            const Str kReason =
                kAction == WsFrameAction::CloseDynamic ? output.payload : conn.ws_close_reason;
            if ((kAction == WsFrameAction::CloseDynamic &&
                 (!output.ready || output.opcode != WsOpcode::Close)) ||
                !conn.ws_close_payload.assign(kCode, kReason)) {
                close_conn_if_live(loop, conn);
                return;
            }
            conn.ws_closing = true;
            conn.ws_close_client_need = true;
            conn.ws_close_upstream_need = true;
            ws_arm_shutdown_deadline(loop, conn);
            if (!ws_drive_close(loop, conn)) close_conn_if_live(loop, conn);
            return;
        }
        if (kAction != WsFrameAction::Drop && kAction != WsFrameAction::Forward) {
            close_conn_if_live(loop, conn);
            return;
        }
    }
    if (conn.ws_pre_tunnel_upstream_closed) {
        // Backend already half-closed during the 101 drain: enter drain mode
        // immediately rather than arming new client reads. Flush any buffered
        // bytes both ways (early upstream→client frames + buffered post-upgrade
        // client→upstream bytes), then tear down once everything has drained.
        conn.ws_upstream_eof = true;
        if (!ws_drain_pump(loop, conn)) {
            close_conn_if_live(loop, conn);
            return;
        }
        ws_close_if_drained(loop, conn);
        return;
    }
    if (conn.recv_buf.len() > 0) {
        // Buffered post-upgrade client bytes: send them upstream. recv stays paused while that
        // send is in flight (correct backpressure); on_ws_client_to_upstream_sent resumes via
        // ws_resume_client_recv, which clears recv_paused_for_send.
        if (!ws_try_send_client_to_upstream(loop, conn)) {
            close_conn_if_live(loop, conn);
            return;
        }
    } else {
        // No buffered bytes: re-arm the client recv via ws_resume_client_recv, NOT a bare
        // submit_recv. ws_stop_client_poll paused this recv on the 101 path (io_uring:
        // recv_paused_for_send = true), and a bare submit_recv no-ops while that flag is set
        // (it only marks recv_pause_rearm_pending) — so with no client send ever in flight to
        // clear it, the tunnel would stall and never read further client frames.
        if (!ws_resume_client_recv(loop, conn)) {
            close_conn_if_live(loop, conn);
            return;
        }
    }
    if (conn.upstream_recv_buf.len() > 0) {
        if (!ws_try_send_upstream_to_client(loop, conn)) close_conn_if_live(loop, conn);
    } else {
        if (!loop->submit_recv_upstream(conn)) close_conn_if_live(loop, conn);
    }
}
// Case-insensitive scan of a comma/whitespace-separated header value for an exact token
// (optionally carrying a "/version" suffix), e.g. "websocket" in "h2c, websocket".
[[nodiscard]] inline bool ws_value_has_token(const char* v, i64 vlen, const char* tok, i64 tlen) {
    StrLength length, token;
    if (!length.try_set(vlen) || !token.try_set(tlen) || (length != 0 && !v) ||
        (token != 0 && !tok))
        return false;
    const auto is_separator = [](char byte) { return byte == ' ' || byte == '\t' || byte == ','; };
    StrLength cursor;
    const auto scan = [&](bool separators) {
        while (cursor < length.value()) {
            range_int<0, INT64_MAX> body;
            if (!body.try_set(cursor.value())) return false;
            if (is_separator(v[body.index()]) != separators) break;
            if (!cursor.try_set_at_most(body + range_constant<1>(), length)) return false;
        }
        return true;
    };
    while (cursor < length.value()) {
        if (!scan(/*separators=*/true)) return false;
        if (cursor == length.value()) break;
        range_int<0, INT64_MAX> start;
        if (!start.try_set(cursor.value())) return false;
        if (!scan(/*separators=*/false)) return false;
        const auto end = cursor;
        const auto n = end - start;
        const char* candidate = v + start.index();
        range_int<0, INT64_MAX> separator;
        if (n >= token.value() &&
            (n == token.value() ||
             (separator.try_set(token.value()) && candidate[separator.index()] == '/')) &&
            http_header_name_eq_ci(candidate, token.value(), tok, token.value()))
            return true;
    }
    return false;
}

#endif  // RUT_ENABLE_WEBSOCKET

template <size_t N>
[[nodiscard]] inline bool response_policy_name_eq(Str name, const char (&literal)[N]) {
    const Str token = lit_str(literal);
    return http_header_name_eq_ci(name.ptr, name.len.value(), token.ptr, token.len.value());
}

// The #252 body slice is eligible for the strict #253 response profile only
// after request-policy materialisation has proved a fixed Content-Length request
// is complete and no client pipeline suffix was included in that request. A
// header-only request remains outside this predicate and keeps the original
// response-policy admission path.
inline bool request_policy_body_response_domain(const Connection& conn) {
    return conn.request_policy_id != 0 && conn.request_body_fully_buffered;
}

inline bool request_policy_body_response_admitted(const Connection& conn) {
    if (!request_policy_body_response_domain(conn) || conn.request_policy_body_pending ||
        conn.req_body_streamed || conn.req_body_remaining != 0 ||
        (conn.req_body_mode != BodyMode::None && conn.req_body_mode != BodyMode::ContentLength) ||
        range_int{conn.recv_buf.len()}.value() != conn.req_initial_send_len)
        return false;
    return conn.response_read_deadline_profile ==
                   ResponseReadDeadlineProfile::FixedContentLengthUploadHeaderOnlyHead
               ? fixed_upload_head_request_policy_is_admitted(conn.request_policy_id)
               : conn.request_policy_id == std::to_underlying(RequestPolicyId::Http11FixedStrip) ||
                     request_policy_preserves_host(conn.request_policy_id);
}

// Check immediately before strict response headers are committed. The body
// counters are advanced before asynchronous upstream writes, so they cannot
// by themselves prove that the complete buffered request was uploaded.
inline bool strict_response_upload_ready(const Connection& conn) {
    // A reusable paired HEAD may publish request 2 after the strict response
    // boundary. Do not publish request 1's headers until its complete request
    // write has actually retired; body counters alone are not ownership
    // evidence for an asynchronous send.
    if (conn.failure_policy_suppress_body && conn.req_client_keep_alive &&
        (!conn.request_upload_complete || conn.upstream_request_incomplete))
        return false;
    if (!request_policy_body_response_domain(conn)) return true;
    return !conn.request_policy_body_pending && conn.req_body_remaining == 0 &&
           (conn.req_body_mode == BodyMode::None ||
            conn.req_body_mode == BodyMode::ContentLength) &&
           conn.request_upload_complete && !conn.upstream_request_incomplete &&
           !conn.req_body_streamed && conn.pipeline_stash_len == 0 &&
           conn.retry_req_send_len == 0 && conn.recv_buf.len() == 0 &&
           response_read_deadline_upstream_reuse_is_stable(conn);
}

// SuppressBody is supported only in the bounded cleartext H1 HEAD/explicit-
// close domain below. Every other execution path remains fail-closed.
inline bool response_policy_runtime_supported(const ForwardResponsePolicySpec& policy) {
    return policy.head_mode == ResponsePolicyHeadMode::Reject;
}

inline bool failure_policy_runtime_supported(const ForwardFailurePolicySpec& policy) {
    return policy.head_mode == FailurePolicyHeadMode::Reject;
}

// A HEAD suppression disposition is meaningful for the success and failure
// serializers only as the same per-request contract.  Response-only
// suppression remains valid for the already supported success path; a failure
// suppression disposition requires the matching response disposition so a
// connect failure can never silently fall back to a normal-body policy.
inline bool forward_policy_head_modes_compatible(const RouteConfig& config,
                                                 u16 response_policy_id,
                                                 u16 failure_policy_id,
                                                 u16 timeout_failure_policy_id) {
    const bool response_suppress =
        response_policy_id != 0 &&
        config.response_policies[range_int{response_policy_id}.template to<i64>() - 1].head_mode ==
            ResponsePolicyHeadMode::SuppressBody;
    const bool failure_suppress =
        failure_policy_id != 0 &&
        config.failure_policies[range_int{failure_policy_id}.template to<i64>() - 1].head_mode ==
            FailurePolicyHeadMode::SuppressBody;
    const bool timeout_failure_suppress =
        timeout_failure_policy_id != 0 &&
        config.failure_policies[range_int{timeout_failure_policy_id}.template to<i64>() - 1]
                .head_mode == FailurePolicyHeadMode::SuppressBody;
    if (timeout_failure_policy_id != 0 && (response_policy_id == 0 || failure_policy_id == 0 ||
                                           timeout_failure_suppress != failure_suppress))
        return false;
    if (failure_suppress && !response_suppress) return false;
    // Response-only SuppressBody is an existing success-only capability; once
    // a failure policy is present it must carry the same disposition rather
    // than silently falling back to a body-bearing failure serializer.
    if (response_suppress && failure_policy_id != 0 && !failure_suppress) return false;
    if (timeout_failure_policy_id != 0 && response_suppress != timeout_failure_suppress)
        return false;
    return true;
}

struct RedirectAuthorityView {
    Str value{};
    bool has_port = false;
    u16 port = 0;
};

[[nodiscard]] inline bool redirect_authority_syntax_valid(Str value, RedirectAuthorityView* out) {
    if (out == nullptr || value.ptr == nullptr || value.len.value() == 0 || value.len.value() > 255)
        return false;
    range_int<0, 256> value_len;
    if (!value_len.try_set(value.len.value())) return false;
    auto colon = value_len;
    for (range_int<0, 255> i; i.value() < value_len.value();) {
        const u8 c = byte_value(value.ptr[i.index()]);
        if (c <= 0x20 || c == 0x7f || c == '/' || c == '?' || c == '#' || c == '@' || c == '[' ||
            c == ']' || c == ',' || c == '\\')
            return false;
        if (c == ':') {
            if (colon != value_len.value()) return false;
            if (!colon.try_set(i.value())) return false;
        }
        if (!i.try_set((i + range_constant<1>()).value())) break;
    }
    if (colon == 0) return false;
    const bool has_port = colon != value_len.value();
    range_int<0, 65536> parsed_port;
    if (has_port) {
        const auto first = colon + range_constant<1>();
        if (first == value_len.value()) return false;
        range_int<0, 255> i;
        if (!i.try_set(first.value())) return false;
        while (i.value() < value_len.value()) {
            const u8 c = byte_value(value.ptr[i.index()]);
            if (c < '0' || c > '9') return false;
            range_int<0, 10> digit;
            if (!digit.try_set((range_int{c} - range_constant<'0'>()).value()) ||
                !parsed_port.try_set((parsed_port.scaled_by<10>() + digit).value()))
                return false;
            if (!i.try_set((i + range_constant<1>()).value())) break;
        }
        if (parsed_port.value() == 0) return false;
    }
    for (range_int<0, 255> i; i.value() < colon.value();) {
        const u8 c = byte_value(value.ptr[i.index()]);
        const bool alpha_num =
            (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
        if (!alpha_num && c != '.' && c != '-' && c != '_') return false;
        if (!i.try_set((i + range_constant<1>()).value())) break;
    }
    out->value = value;
    out->has_port = has_port;
    out->port = parsed_port.to<u16>();
    return true;
}

inline bool response_policy_suppress_head_admitted(const Connection& conn,
                                                   const ForwardResponsePolicySpec& policy,
                                                   bool paired_failure,
                                                   u16 request_policy_id) {
    // This is intentionally the complete bounded HEAD domain. Response-only
    // suppression keeps its original explicit-close shape. A paired failure
    // policy additionally admits the ordinary HTTP/1.1 default keep-alive
    // shape (no Connection field, or one that is exactly `keep-alive`); every
    // other token-list shape still fails below.
    if (policy.head_mode != ResponsePolicyHeadMode::SuppressBody ||
        policy.connection != ResponsePolicyConnection::Request)
        return false;
    if (conn.recv_buf.data() == nullptr || conn.recv_buf.len() == 0) return false;
    HttpParser parser;
    ParsedRequest req;
    parser.reset();
    // ID4 (`host: .preserve`) admits a bare, non-empty `Upgrade` header with
    // no `Connection: upgrade` nomination -- "admitted" means only that the
    // request is not rejected for it, not that the header reaches the wire:
    // its serializer (`apply_preserve_host_lowercase_request_policy`) always
    // strips every `Upgrade` field unconditionally (`drop_fixed`), so it
    // never appears in the forwarded request. This is a deliberate
    // divergence from Envoy, which forwards a bare `Upgrade` header
    // unchanged on the wire (Rut's request_policy path has no
    // upgrade-tunnel capability to preserve it for; see the body-inspection
    // comment near `inspect_request_policy_body` above, corrected the same
    // way, Codex sweep-13 review, PR #696). The genuine-upgrade shape --
    // `Upgrade` together with a `Connection: upgrade` nomination -- stays
    // fail-closed for every policy, ID4 included, because Rut's
    // request_policy path has no upgrade-tunnel capability. Every other
    // policy keeps the original closed contract of rejecting any `Upgrade`
    // header outright.
    const bool id4_route = request_policy_preserves_host(request_policy_id);
    if (parser.parse(conn.recv_buf.data(), conn.recv_buf.len(), &req) != ParseStatus::Complete)
        return false;
    // `req.has_upgrade_header` walks the Upgrade value as a comma-separated
    // token list and only sets the flag when it finds an actual non-comma,
    // non-OWS token (Codex sweep-8 review, PR #696): a value consisting
    // solely of commas and/or OWS, such as "," or ", ,", leaves the flag
    // false even though the field's trimmed raw value (`header.value`,
    // already OWS-trimmed by the parser for every stored header, matching
    // the `Expect` handling further below) is non-empty. Compute presence
    // directly from that trimmed raw value instead of the parser's flag, so
    // a comma-only `Upgrade` value still counts as semantically present for
    // both the top-of-body check right below and the genuine-upgrade
    // nomination check inside the `Connection` token scan further down.
    bool upgrade_value_nonempty = false;
    for (u32 i = 0; i < req.header_count; i++) {
        if (http_header_name_eq_ci(
                req.headers[i].name.ptr, req.headers[i].name.len.value(), "upgrade", 7) &&
            req.headers[i].value.len.value() != 0)
            upgrade_value_nonempty = true;
    }
    if (req.method != HttpMethod::HEAD || req.version != HttpVersion::Http11 ||
        req.path.ptr == nullptr || req.path.len.value() == 0 || req.path.ptr[0] != '/' ||
        req.has_content_length || req.chunked ||
        (id4_route ? (req.upgrade && upgrade_value_nonempty)
                   : (req.upgrade || upgrade_value_nonempty)))
        return false;
    decltype(req.header_count) host_count = 0;
    range_int<0, __int128_t{kMaxHeaders} + 1> connection_count;
    // Set only for ID4 when the single `Connection` header carries a
    // case-insensitive `close` token among its comma-separated,
    // OWS-trimmed tokens (each of which -- other than a genuine `upgrade`
    // nomination or a protected name -- is otherwise freely admitted; see
    // the token scan below). See the shape classification at the end of
    // this function for why this -- rather than the connection-count-0/
    // exact-"close" cache fields alone -- decides ID4 admission whenever
    // any non-persistence-affecting token is also nominated.
    bool connection_close_token_seen = false;
    // Set when a client `Expect` field's value is semantically present
    // (non-empty after OWS trimming -- `header.value` is already OWS-
    // trimmed by the parser). See the final return's use of this in place
    // of the raw-presence `conn.req_client_has_expect` cache field.
    bool expect_semantically_present = false;
    const Header* host = nullptr;
    for (decltype(req.header_count) i = 0; i < req.header_count; i++) {
        const Header& header = req.headers[i];
        const Str name = header.name;
        if (http_header_name_eq_ci(name.ptr, name.len.value(), "host", 4)) {
            if (host_count != 0) return false;
            host_count = 1;
            host = &header;
        } else if (http_header_name_eq_ci(name.ptr, name.len.value(), "connection", 10)) {
            // Count each field once, so connection_count stays bounded by req.header_count.
            if (!connection_count.try_set((connection_count + range_constant<1>()).value()))
                return false;
            if (id4_route) {
                // ID4's ordinary serializer path
                // (`apply_preserve_host_lowercase_request_policy`) admits
                // and drops an arbitrary Connection-nominated header --
                // failing the whole request closed only for the protected
                // names `request_policy_connection_nomination_is_protected`
                // checks (content-length/host/the three forwarded-
                // provenance headers/a pseudo-header-shaped token) -- and
                // never rejects a nomination merely for being outside a
                // small allowlist (Codex round-17 review, PR #696: a
                // `Connection: X-Foo` + `X-Foo: 1` request is safely
                // admitted and both fields dropped by that ordinary path,
                // exactly like Envoy's own `sanitizeConnectionHeader`, so
                // this preflight must not 400 it either). This scanner
                // shares that same classifier rather than maintaining a
                // second, narrower allowlist. A genuine upgrade -- a
                // nominated `upgrade` token together with a semantically
                // present `Upgrade` value (`upgrade_value_nonempty` above) --
                // still fails closed here explicitly (the top-of-body check
                // above already covers it too); every other token,
                // including `te`, `close`, `keep-alive`, and an
                // otherwise-arbitrary name, is admitted. Persistence is
                // decided by the `close` token alone (`connection_close_
                // token_seen` below), independent of what else is
                // nominated in the same value, matching the shape
                // classification at the end of this function. Envoy
                // coalesces `Connection` as an inline, list-valued header,
                // and the ordinary ID4 serializer's own nomination scan
                // already iterates every physical `Connection` field rather
                // than requiring exactly one (Codex round-18 review, PR
                // #696): `connection_count` above is therefore not bounded
                // for ID4 here either -- this branch runs, and
                // `connection_close_token_seen` accumulates, once per
                // physical field, so e.g. `Connection: TE` followed by a
                // separate `Connection: X-Foo` is the union of both.
                const char* value_start = header.value.ptr;
                const char* value_end = value_start + header.value.len.value();
                const char* tok = value_start;
                while (tok <= value_end) {
                    const char* tok_end = tok;
                    while (tok_end < value_end && *tok_end != ',') tok_end++;
                    const char* t0 = tok;
                    const char* t1 = tok_end;
                    while (t0 < t1 && (*t0 == ' ' || *t0 == '\t')) t0++;
                    while (t1 > t0 && (t1[-1] == ' ' || t1[-1] == '\t')) t1--;
                    if (t1 > t0) {
                        range_int<0, __int128_t{UINT32_MAX} + 1> tok_span;
                        if (!tok_span.try_set(t1 - t0)) return false;
                        const auto tok_len = tok_span.to<decltype(UINT32_MAX)>();
                        const bool is_close = http_header_name_eq_ci(t0, tok_len, "close", 5);
                        const bool is_genuine_upgrade_nomination =
                            upgrade_value_nonempty &&
                            http_header_name_eq_ci(t0, tok_len, "upgrade", 7);
                        if (is_genuine_upgrade_nomination ||
                            request_policy_connection_nomination_is_protected(
                                reinterpret_cast<const u8*>(t0), tok_len))
                            return false;
                        connection_close_token_seen |= is_close;
                    }
                    if (tok_end >= value_end) break;
                    tok = tok_end + 1;
                }
            } else if (connection_count > 1 ||
                       !((header.value.len.value() == 5 &&
                          http_header_name_eq_ci(
                              header.value.ptr, header.value.len.value(), "close", 5)) ||
                         (paired_failure && http_connection_value_is_exact_keep_alive(
                                                header.value.ptr, header.value.len.value())))) {
                // Non-ID4 policies keep the original closed contract: at
                // most one physical `Connection` field, and its value must
                // be exactly the single literal token `close`, or -- with a
                // paired failure policy -- `keep-alive`, which restates the
                // HTTP/1.1 default admitted below.
                return false;
            }
        } else if (http_header_name_eq_ci(name.ptr, name.len.value(), "content-length", 14) ||
                   http_header_name_eq_ci(name.ptr, name.len.value(), "transfer-encoding", 17)) {
            if (!conn.request_policy_id || paired_failure) return false;
        } else if (http_header_name_eq_ci(name.ptr, name.len.value(), "expect", 6)) {
            // An empty or OWS-only `Expect` field carries no expectation at
            // all (RFC 9110 defines only the "100-continue" expect-value),
            // matching `inspect_request_policy_body`'s `has_expect`
            // computation (Codex round-9 review): it is semantically absent,
            // and every supported policy's fixed strip list (`Expect` is in
            // ID1-3's `strip_headers` and ID4's `drop_fixed`) removes the
            // field regardless of value, so this preflight must not reject
            // it just because the field name is present. `header.value` is
            // already OWS-trimmed by the parser, so a zero length here means
            // exactly that. A semantically present (non-empty) value keeps
            // the original closed contract (Codex round-15 review, PR #696).
            if (header.value.len.value() != 0) {
                expect_semantically_present = true;
                if (!conn.request_policy_id || paired_failure) return false;
            }
        } else if (http_header_name_eq_ci(name.ptr, name.len.value(), "te", 2) ||
                   http_header_name_eq_ci(name.ptr, name.len.value(), "upgrade", 7)) {
            // ID4's serializer canonicalizes every physical `TE` field
            // regardless of its value and unconditionally strips a bare,
            // non-nominated `Upgrade` field (`drop_fixed` in
            // `apply_preserve_host_lowercase_request_policy`), matching
            // Envoy; the genuine-upgrade shape is already excluded above
            // (this function's own top-of-body check) and below
            // (`conn.req_wants_upgrade` in the return expression)
            // regardless of this branch, so it is safe to admit here for
            // ID4 whether or not this evaluation is for a paired failure
            // disposition -- unlike content-length/transfer-encoding/
            // expect above, TE/Upgrade admission for ID4 does not depend on
            // a request policy actually being committed yet, since the
            // route's *intended* policy (the `request_policy_id` parameter)
            // already proves the serializer that will run knows how to
            // canonicalize/strip these two headers. `conn.request_policy_id`
            // is not yet committed at this preflight's call sites (see the
            // `authority_ok` comment below), so `request_policy_id` (not
            // the not-yet-set connection field) decides ID4-ness here.
            // Every other policy keeps the original closed contract (Codex
            // round-11 review, PR #696).
            if (!id4_route) return false;
        }
    }
    RedirectAuthorityView authority;
    // ID4 (`host: .preserve`) forwards the client's Host authority verbatim
    // and validates it with the Envoy-compatible `HeaderUtility::
    // authorityIsValid`-derived grammar (`request_policy_host_authority_is_valid`
    // above), which -- unlike the legacy `redirect_authority_syntax_valid` above,
    // written for the fixed-upstream-Host policies that never see an IPv6
    // literal -- admits `[`/`]` and the extra colon an IPv6 literal or its
    // port suffix requires (e.g. `Host: [::1]`). This preflight must accept
    // exactly the same authorities the ID4 serializer (`apply_preserve_host_
    // lowercase_request_policy`) will later admit, or a route pairing ID4
    // with `head_mode: .suppressBody` response/failure policies -- the
    // exact shape `put_forward_route` emits -- would 400 a request the
    // serializer itself accepts and forwards (Codex round-9 review, PR
    // #696). Non-ID4 policies keep the legacy grammar unchanged. `conn.
    // request_policy_id` is not yet committed at this preflight's call sites
    // (it is written only once the request policy actually materializes),
    // so the caller passes the route's intended request policy id in
    // explicitly rather than reading a not-yet-set `conn` field.
    const bool authority_ok =
        host != nullptr &&
        (request_policy_preserves_host(request_policy_id)
             ? (host->value.len.value() != 0 &&
                request_policy_host_authority_is_valid(reinterpret_cast<const u8*>(host->value.ptr),
                                                       host->value.len.value()))
             : redirect_authority_syntax_valid(host->value, &authority));
    // A count limit on physical `Connection` fields only applies to non-ID4
    // policies here: ID4 aggregates every physical field above (Codex
    // round-18 review, PR #696), matching Envoy's own inline, list-valued
    // `Connection` storage and the ordinary ID4 serializer's own nomination
    // scan, so `connection_count > 1` alone must not fail ID4 closed.
    if (paired_failure && (host_count != 1 || (!id4_route && connection_count > 1) ||
                           host == nullptr || !authority_ok))
        return false;
    const bool explicit_close_shape =
        !conn.req_client_keep_alive && conn.req_client_connection_close &&
        conn.req_client_connection_close_exact && conn.req_client_connection_count == 1;
    const bool default_keep_alive_shape = paired_failure && conn.req_client_keep_alive &&
                                          !conn.req_client_connection_close &&
                                          !conn.req_client_connection_close_exact &&
                                          request_connection_restates_default_persistence(conn);
    // ID4 only: a `Connection` value validated above (every token either a
    // protected name -- fail closed -- or a safely nominated/persistence
    // token -- admitted; `connection_close_token_seen` set iff a `close`
    // token is among them) is classified by persistence, not by exact byte
    // match against the literal `close`, since none of the admitted
    // non-`close` tokens (`te`, `keep-alive`, a genuine-upgrade-free
    // `upgrade`, or an arbitrary nominated name) affect persistence. A
    // `close` token present means the connection closes exactly like the
    // plain `Connection: close` shape (`conn.req_client_connection_close_
    // exact` is false here for e.g. `close, te` or `close, x-foo`, which is
    // why this is a separate term rather than folded into
    // `explicit_close_shape`); its absence means this is an ordinary
    // default-persistent request that merely also carries one or more
    // harmless nominations, gated the same way `default_keep_alive_shape`
    // is (paired-failure evaluation only, per the response-only-suppression
    // contract above) since such a `Connection` value is otherwise
    // identical, for persistence purposes, to sending no `Connection`
    // header at all (Codex round-13/round-17 review, PR #696).
    // `connection_count != 0` here (rather than `== 1`) reflects one or
    // more physical `Connection` fields having been aggregated above
    // (Codex round-18 review, PR #696): the token union across however many
    // physical fields there were is what `connection_close_token_seen`
    // already captures, and this shape only needs to know at least one such
    // field was present, not exactly how many.
    //
    // Deliberately does NOT consult `conn.req_client_keep_alive`/
    // `conn.req_client_connection_close` for ID4 persistence, even though
    // `match_connection` (`src/runtime/http_parser.cc`) now makes its
    // `keep-alive` branch check `!req->connection_close` before setting
    // `keep_alive`, so a `Connection: close` field followed by a separate,
    // later `Connection: keep-alive` field no longer flips `keep_alive` back
    // to `true` there (Codex sweep-3 review, PR #696, fixed the parser
    // itself, not just this preflight) -- an earlier revision of this
    // comment cited that now-fixed order-dependence as the reason to avoid
    // those two fields, which is no longer accurate and must not be read as
    // a description of current parser behavior (Codex sweep-10 review, PR
    // #696). The real reason to keep using `connection_close_token_seen`
    // instead is unrelated to that bug: this preflight already performs its
    // own per-token scan across every physical `Connection` field above,
    // because it must independently fail closed on a protected-name
    // nomination and detect a genuine-upgrade nomination -- checks the
    // generic parser's cached `req_client_*` fields do not perform. Reusing
    // that same scan's incidentally-computed close-token result keeps
    // persistence classification and token validation as one pass over one
    // set of data, rather than adding a second, separate dependency on the
    // parser's own aggregate fields (which serve every other consumer, not
    // only this ID4 shape) that would need to be proven equivalent to this
    // scan on every future change to either side.
    const bool id4_close_with_te_shape =
        id4_route && connection_count != 0 && connection_close_token_seen;
    const bool id4_default_keep_alive_with_te_shape =
        id4_route && paired_failure && connection_count != 0 && !connection_close_token_seen;
    return policy.connection == ResponsePolicyConnection::Request &&
           conn.req_method == std::to_underlying(LogHttpMethod::Head) &&
           conn.req_http_version == std::to_underlying(HttpVersion::Http11) &&
           (explicit_close_shape || default_keep_alive_shape || id4_close_with_te_shape ||
            id4_default_keep_alive_with_te_shape) &&
           !conn.req_client_has_content_length && !conn.tls_active &&
           !conn.req_client_has_transfer_encoding && (id4_route || !conn.req_client_has_te) &&
           // `conn.req_client_has_expect` is raw field-name presence; an
           // empty/OWS-only `Expect` is semantically absent (see the
           // per-header-loop comment above), so `expect_semantically_
           // present` -- computed from the same trimmed value -- decides
           // admission here instead (Codex round-15 review, PR #696).
           !expect_semantically_present &&
           // A bare, non-nominated `Upgrade` is ID4-admitted per the
           // top-of-body and per-header-loop comments above; a genuine
           // upgrade (Upgrade + Connection: upgrade nomination) is still
           // excluded unconditionally by `!conn.req_wants_upgrade` below,
           // regardless of `id4_route`.
           (id4_route || !conn.req_client_has_upgrade_header) &&
           conn.protocol == ConnProtocol::Http11 && conn.req_path_canon.ptr != nullptr &&
           conn.req_body_mode == BodyMode::None && conn.req_body_remaining == 0 &&
           !conn.request_body_fully_buffered && !conn.req_malformed && !conn.req_wants_upgrade &&
           conn.req_header_override_count == 0 && !conn.req_header_override_overflow &&
           conn.resp_header_mutation_count == 0 && conn.resp_header_mutation_pending_count == 0 &&
           !conn.resp_header_mutation_pending_overflow && !conn.resp_header_mutation_overflow &&
           conn.pipeline_stash_len == 0 && conn.req_initial_send_len != 0 &&
           range_int{conn.recv_buf.len()}.value() == conn.req_initial_send_len;
}

inline ResponseReadDeadlineProfile classify_response_read_deadline_profile(
    const Connection& conn,
    const ForwardResponsePolicySpec& response,
    const ForwardFailurePolicySpec& failure,
    const ForwardFailurePolicySpec& timeout,
    ForwardResponseBufferingMode buffering,
    u16 request_policy_id) {
    const bool common = response.version == ResponsePolicyVersion::Http11 &&
                        response.framing == ResponsePolicyFraming::ContentLength &&
                        response.connection == ResponsePolicyConnection::Request &&
                        failure.version == ForwardFailurePolicyVersion::Http11 &&
                        failure.status_code == kStatusBadGateway &&
                        failure.connection == ForwardFailurePolicyConnection::Request &&
                        timeout.version == ForwardFailurePolicyVersion::Http11 &&
                        timeout.connection == ForwardFailurePolicyConnection::Request;
    if (!common) return ResponseReadDeadlineProfile::None;

    if (response.head_mode == ResponsePolicyHeadMode::SuppressBody &&
        failure.head_mode == FailurePolicyHeadMode::SuppressBody &&
        timeout.head_mode == FailurePolicyHeadMode::SuppressBody &&
        response_policy_suppress_head_admitted(
            conn, response, /*paired_failure=*/true, request_policy_id))
        return ResponseReadDeadlineProfile::HeaderOnlyHead;

    // A positive Content-Length HEAD request still has to be uploaded in full
    // before the response deadline owner can be published. The shared fixed
    // upload inspector owns the request parser and exact framing proof; the
    // classifier deliberately has no route/config knowledge.
    ResponseReadDeadlineFixedUploadRequest fixed_upload_head{};
    if (response.head_mode == ResponsePolicyHeadMode::SuppressBody &&
        failure.head_mode == FailurePolicyHeadMode::SuppressBody &&
        timeout.head_mode == FailurePolicyHeadMode::SuppressBody &&
        response_read_deadline_fixed_upload_profile_method_admitted(
            ResponseReadDeadlineProfile::FixedContentLengthUploadHeaderOnlyHead,
            conn.req_method,
            buffering) &&
        conn.req_http_version == std::to_underlying(HttpVersion::Http11) && conn.keep_alive &&
        conn.req_client_keep_alive && !conn.req_client_connection_close &&
        !conn.req_client_connection_close_exact &&
        request_connection_restates_default_persistence(conn) &&
        conn.req_client_has_content_length && !conn.req_client_has_transfer_encoding &&
        !conn.req_client_has_te && !conn.req_client_has_expect &&
        !conn.req_client_has_upgrade_header && !conn.req_malformed && !conn.req_wants_upgrade &&
        conn.req_path_canon.ptr != nullptr && conn.req_body_mode == BodyMode::ContentLength &&
        !conn.request_body_fully_buffered && !conn.req_body_streamed &&
        conn.request_policy_id == 0 && !conn.request_policy_body_pending &&
        conn.pending_forward_request_policy_id == 0 &&
        conn.pending_forward_response_policy_id == 0 &&
        conn.pending_forward_failure_policy_id == 0 &&
        conn.pending_forward_timeout_failure_policy_id == 0 &&
        conn.req_header_override_count == 0 && !conn.req_header_override_overflow &&
        conn.resp_header_mutation_count == 0 && conn.resp_header_mutation_pending_count == 0 &&
        !conn.resp_header_mutation_pending_overflow && !conn.resp_header_mutation_overflow &&
        conn.pipeline_depth == 0 && conn.pipeline_stash_len == 0 &&
        conn.protocol == ConnProtocol::Http11 && !conn.tls_active && conn.h2.empty() &&
        inspect_response_read_deadline_fixed_upload_request(
            conn,
            ResponseReadDeadlineProfile::FixedContentLengthUploadHeaderOnlyHead,
            buffering,
            &fixed_upload_head) &&
        fixed_upload_head.header_end == conn.req_header_end &&
        range_int{fixed_upload_head.content_length}.value() == conn.req_content_length &&
        conn.req_initial_send_len == range_int{conn.recv_buf.len()}.value() &&
        conn.req_body_remaining == range_int{fixed_upload_head.total_length}.template to<i64>() -
                                       range_int{conn.recv_buf.len()}.template to<i64>())
        return ResponseReadDeadlineProfile::FixedContentLengthUploadHeaderOnlyHead;

    // A bounded fixed-upload profile keeps the complete request private until
    // the request policy has rebuilt it and the exact bytes have been sent on a
    // fresh upstream connection.  It deliberately shares the non-HEAD CL0
    // response contract, but has a distinct identity so no bodyless predicate
    // can manufacture upload completion.
    ResponseReadDeadlineFixedUploadRequest fixed_upload{};
    if (response.head_mode == ResponsePolicyHeadMode::Reject &&
        failure.head_mode == FailurePolicyHeadMode::Reject &&
        timeout.head_mode == FailurePolicyHeadMode::Reject &&
        response_read_deadline_fixed_upload_method_admitted(conn.req_method, buffering) &&
        conn.req_http_version == std::to_underlying(HttpVersion::Http11) && conn.keep_alive &&
        conn.req_client_keep_alive && !conn.req_client_connection_close &&
        !conn.req_client_connection_close_exact &&
        request_connection_restates_default_persistence(conn) &&
        conn.req_client_has_content_length && !conn.req_client_has_transfer_encoding &&
        !conn.req_client_has_te && !conn.req_client_has_expect &&
        !conn.req_client_has_upgrade_header && !conn.req_malformed && !conn.req_wants_upgrade &&
        conn.req_path_canon.ptr != nullptr && conn.req_body_mode == BodyMode::ContentLength &&
        !conn.request_body_fully_buffered && !conn.req_body_streamed &&
        conn.req_header_override_count == 0 && !conn.req_header_override_overflow &&
        conn.resp_header_mutation_count == 0 && conn.resp_header_mutation_pending_count == 0 &&
        !conn.resp_header_mutation_pending_overflow && !conn.resp_header_mutation_overflow &&
        conn.pipeline_depth == 0 && conn.pipeline_stash_len == 0 &&
        conn.protocol == ConnProtocol::Http11 && !conn.tls_active &&
        inspect_response_read_deadline_fixed_upload_request(conn, buffering, &fixed_upload) &&
        fixed_upload.header_end == conn.req_header_end &&
        range_int{fixed_upload.content_length}.value() == conn.req_content_length &&
        conn.req_initial_send_len == range_int{conn.recv_buf.len()}.value() &&
        conn.req_body_remaining == range_int{fixed_upload.total_length}.template to<i64>() -
                                       range_int{conn.recv_buf.len()}.template to<i64>())
        return ResponseReadDeadlineProfile::FixedContentLengthUploadNonHeadContentLengthZero;

    // The second admitted profile is deliberately a raw, bodyless HTTP/1.1
    // origin-form non-HEAD request. Preflight admits its exact single-close
    // variant only for complete buffering; other modes retain the default
    // persistence requirement.
    const bool default_persistence = response_read_deadline_default_persistence_is_stable(conn);
    const bool exact_close =
        !conn.req_keep_alive && !conn.req_client_keep_alive && conn.req_client_connection_close &&
        conn.req_client_connection_close_exact && conn.req_client_connection_count == 1;
    if (response.head_mode != ResponsePolicyHeadMode::Reject ||
        failure.head_mode != FailurePolicyHeadMode::Reject ||
        timeout.head_mode != FailurePolicyHeadMode::Reject ||
        !response_read_deadline_non_head_method_admitted(conn.req_method) ||
        conn.req_http_version != std::to_underlying(HttpVersion::Http11) || !conn.keep_alive ||
        (!default_persistence && !exact_close) || conn.req_client_has_content_length ||
        conn.req_client_has_transfer_encoding || conn.req_client_has_te ||
        conn.req_client_has_expect || conn.req_client_has_upgrade_header || conn.req_malformed ||
        conn.req_wants_upgrade || conn.req_path_canon.ptr == nullptr ||
        conn.req_body_mode != BodyMode::None || conn.req_body_remaining != 0 ||
        conn.request_body_fully_buffered || conn.req_body_streamed ||
        conn.req_header_override_count != 0 || conn.req_header_override_overflow ||
        conn.resp_header_mutation_count != 0 || conn.resp_header_mutation_pending_count != 0 ||
        conn.resp_header_mutation_pending_overflow || conn.resp_header_mutation_overflow ||
        conn.pipeline_stash_len != 0 || conn.protocol != ConnProtocol::Http11 ||
        (conn.tls_active &&
         (!response_read_deadline_tls_http11_engine_is_stable(conn) ||
          !forward_response_buffering_uses_content_length_machinery(buffering) ||
          conn.req_method != std::to_underlying(LogHttpMethod::Get) ||
          conn.request_policy_id != 0 || conn.request_policy_body_pending ||
          conn.pending_forward_request_policy_id != 0 || conn.pipeline_depth != 0 ||
          conn.http1_pipeline_request_generation != 0)))
        return ResponseReadDeadlineProfile::None;
    if (conn.recv_buf.data() == nullptr || conn.recv_buf.len() == 0)
        return ResponseReadDeadlineProfile::None;
    const bool coalesced_get = inspect_response_read_deadline_coalesced_get_phase1(conn);
    const auto request_view_len = coalesced_get ? conn.req_header_end : conn.recv_buf.len();
    HttpParser parser;
    ParsedRequest request;
    parser.reset();
    if (parser.parse(conn.recv_buf.data(), request_view_len, &request) != ParseStatus::Complete ||
        parser.header_end != request_view_len ||
        route_method_key(request.method) !=
            route_method_key(static_cast<LogHttpMethod>(conn.req_method)) ||
        request.version != HttpVersion::Http11 || request.path.ptr == nullptr ||
        request.path.len.value() == 0 || request.path.ptr[0] != '/')
        return ResponseReadDeadlineProfile::None;
    decltype(request.header_count) host_count = 0;
    decltype(request.header_count) connection_count = 0;
    decltype(request.header_count) connection_keep_alive_count = 0;
    for (decltype(request.header_count) i = 0; i < request.header_count; ++i) {
        const Str name = request.headers[i].name;
        if (http_header_name_eq_ci(name.ptr, name.len.value(), "host", 4)) {
            if (host_count != 0 || request.headers[i].value.len.value() == 0)
                return ResponseReadDeadlineProfile::None;
            host_count = 1;
        } else if (http_header_name_eq_ci(name.ptr, name.len.value(), "connection", 10)) {
            if (connection_count != 0) return ResponseReadDeadlineProfile::None;
            const Header& header = request.headers[i];
            if (http_connection_value_is_exact_keep_alive(header.value.ptr,
                                                          header.value.len.value())) {
                connection_keep_alive_count = 1;
            } else if (header.value.len.value() != 5 ||
                       !http_header_name_eq_ci(
                           header.value.ptr, header.value.len.value(), "close", 5)) {
                return ResponseReadDeadlineProfile::None;
            }
            connection_count = 1;
        } else if (http_header_name_eq_ci(name.ptr, name.len.value(), "content-length", 14) ||
                   http_header_name_eq_ci(name.ptr, name.len.value(), "transfer-encoding", 17) ||
                   http_header_name_eq_ci(name.ptr, name.len.value(), "te", 2) ||
                   http_header_name_eq_ci(name.ptr, name.len.value(), "expect", 6) ||
                   http_header_name_eq_ci(name.ptr, name.len.value(), "upgrade", 7)) {
            return ResponseReadDeadlineProfile::None;
        }
    }
    const bool raw_default_persistence =
        connection_count == 0 || (connection_count == 1 && connection_keep_alive_count == 1);
    const bool raw_exact_close = connection_count == 1 && connection_keep_alive_count == 0;
    if (host_count != 1 ||
        !((default_persistence && raw_default_persistence) || (exact_close && raw_exact_close)))
        return ResponseReadDeadlineProfile::None;
    return ResponseReadDeadlineProfile::BodylessNonHeadContentLengthZero;
}

inline u32 strict_response_dec(char* out, u32 value);
inline u32 strict_response_date(char* out, u64 now_us);

namespace detail {

// The two policy specs that flow through `build_bounded_local_response_bytes`
// (StrictLocalResponsePolicySpec and ForwardFailurePolicySpec) each carry
// their own closed `header_order` enum. This shared 3-way tag lets one
// template body switch on layout without ever naming an enumerator the other
// spec's enum doesn't have (`StrictLocalResponseHeaderOrder::DateServerLength`
// has no `FailurePolicyHeaderOrder` counterpart).
enum class LocalReplyHeaderOrderKind : u8 { Synthesized, DateServerLength, LengthTypeDateServer };

inline LocalReplyHeaderOrderKind local_reply_header_order_kind(
    StrictLocalResponseHeaderOrder value) {
    if (value == StrictLocalResponseHeaderOrder::DateServerLength)
        return LocalReplyHeaderOrderKind::DateServerLength;
    if (value == StrictLocalResponseHeaderOrder::LengthTypeDateServer)
        return LocalReplyHeaderOrderKind::LengthTypeDateServer;
    return LocalReplyHeaderOrderKind::Synthesized;
}

inline LocalReplyHeaderOrderKind local_reply_header_order_kind(FailurePolicyHeaderOrder value) {
    return value == FailurePolicyHeaderOrder::LengthTypeDateServer
               ? LocalReplyHeaderOrderKind::LengthTypeDateServer
               : LocalReplyHeaderOrderKind::Synthesized;
}

}  // namespace detail

template <typename Policy>
inline bool build_bounded_local_response_bytes(const Connection& conn,
                                               const Policy& policy,
                                               bool suppress_body,
                                               u8* out,
                                               u32 out_cap,
                                               u32* out_len) {
    if (out_len == nullptr) return false;
    *out_len = 0;
    if (out == nullptr) return false;
    u32 physical_body_len;
    if (!range_int{policy.body.len.value()}.to(&physical_body_len)) return false;
    const auto capacity = range_int{out_cap};
    Http1BufferExtent pos;
    auto put = [&](const u8* data, i64 len) {
        Http1BufferExtent size, next;
        if ((data == nullptr && len != 0) || !size.try_set(len) ||
            !next.try_set_at_most(pos + size, capacity))
            return false;
        // Borrowed views may overlap the output.
        if (size != 0) {
            const auto destination =
                (next - size.max(range_constant<1>())).max(range_constant<0>());
            __builtin_memmove(out + destination.index(), data, size.to_u64());
        }
        pos = next;
        return true;
    };
    auto put_lit = [&](const char* text) {
        StrLength length;
        return length.try_set(__builtin_strlen(text)) &&
               put(reinterpret_cast<const u8*>(text), length.value());
    };
    char status[3] = {
        last_decimal_digit(range_int{policy.status_code}.template divided_by<100>().to_u64()),
        last_decimal_digit(range_int{policy.status_code}.template divided_by<10>().to_u64()),
        last_decimal_digit(range_int{policy.status_code}.to_u64())};
    char date[32];
    char length[10];
    const u32 date_len = strict_response_date(date, realtime_us());
    if (date_len == 0) return false;
    const bool keep_alive = conn.keep_alive && conn.req_client_keep_alive;
    const auto order_kind = detail::local_reply_header_order_kind(policy.header_order);
    if (order_kind == detail::LocalReplyHeaderOrderKind::Synthesized) {
        const u32 length_len = strict_response_dec(length, physical_body_len);
        if (!put_lit("HTTP/1.1 ") || !put(reinterpret_cast<const u8*>(status), 3) ||
            !put_lit(" ") ||
            !put(reinterpret_cast<const u8*>(policy.reason.ptr), policy.reason.len.value()) ||
            !put_lit("\r\nServer: ") ||
            !put(reinterpret_cast<const u8*>(policy.server.ptr), policy.server.len.value()) ||
            !put_lit("\r\nDate: ") || !put(reinterpret_cast<const u8*>(date), date_len) ||
            !put_lit("\r\nContent-Type: ") ||
            !put(reinterpret_cast<const u8*>(policy.content_type.ptr),
                 policy.content_type.len.value()) ||
            !put_lit("\r\nContent-Length: ") ||
            !put(reinterpret_cast<const u8*>(length), length_len) || !put_lit("\r\nConnection: "))
            return false;
        // Body disposition and downstream persistence are orthogonal: paired
        // HEAD suppresses configured representation bytes, while connection:
        // request still follows the parsed client request's lifetime.
        if (!put_lit(keep_alive ? "keep-alive\r\n\r\n" : "close\r\n\r\n") ||
            (!suppress_body &&
             !put(reinterpret_cast<const u8*>(policy.body.ptr), policy.body.len.value())))
            return false;
        if (!pos.to(out_len)) return false;
        return true;
    }
    // Envoy H1 local-reply layouts (docs/envoy-converter.md; envoy-pr-plan.md
    // PR5, oracle overrides): lowercase header names, `connection: close`
    // appended only when the downstream connection is closing, and a fixed
    // Envoy header order rather than the nginx-compatible one above.
    // `DateServerLength` is the empty-body no-route 404
    // (`date, server, [connection: close,] content-length: 0`);
    // `LengthTypeDateServer` is the bodied shape, e.g. a 503 connect failure
    // (`content-length, content-type, date, server, [connection: close]`).
    if (!put_lit("HTTP/1.1 ") || !put(reinterpret_cast<const u8*>(status), 3) || !put_lit(" ") ||
        !put(reinterpret_cast<const u8*>(policy.reason.ptr), policy.reason.len.value()) ||
        !put_lit("\r\n"))
        return false;
    if (order_kind == detail::LocalReplyHeaderOrderKind::LengthTypeDateServer) {
        const u32 length_len = strict_response_dec(length, physical_body_len);
        if (!put_lit("content-length: ") || !put(reinterpret_cast<const u8*>(length), length_len) ||
            !put_lit("\r\ncontent-type: ") ||
            !put(reinterpret_cast<const u8*>(policy.content_type.ptr),
                 policy.content_type.len.value()) ||
            !put_lit("\r\ndate: ") || !put(reinterpret_cast<const u8*>(date), date_len) ||
            !put_lit("\r\nserver: ") ||
            !put(reinterpret_cast<const u8*>(policy.server.ptr), policy.server.len.value()))
            return false;
    } else {
        if (!put_lit("date: ") || !put(reinterpret_cast<const u8*>(date), date_len) ||
            !put_lit("\r\nserver: ") ||
            !put(reinterpret_cast<const u8*>(policy.server.ptr), policy.server.len.value()))
            return false;
    }
    if (!keep_alive && !put_lit("\r\nconnection: close")) return false;
    if (order_kind == detail::LocalReplyHeaderOrderKind::DateServerLength &&
        !put_lit("\r\ncontent-length: 0"))
        return false;
    if (!put_lit("\r\n\r\n")) return false;
    if (!suppress_body &&
        !put(reinterpret_cast<const u8*>(policy.body.ptr), policy.body.len.value()))
        return false;
    if (!pos.to(out_len)) return false;
    return true;
}

namespace detail {

// Dedicated serializer for the complete derived NoContent204 tuple. Selection
// is by complete profile only; numeric status 204 never reaches this builder by
// itself.
inline bool build_no_content204_response_bytes(const Connection& conn,
                                               const StrictLocalResponsePolicySpec& policy,
                                               bool suppress_body,
                                               u8* out,
                                               u32 out_cap,
                                               u32* out_len) {
    if (out_len == nullptr) return false;
    *out_len = 0;
    if (strict_local_response_policy_profile(policy) != StrictLocalResponseProfile::NoContent204 ||
        suppress_body != (conn.req_method == std::to_underlying(LogHttpMethod::Head)) ||
        out == nullptr)
        return false;

    const bool keep_alive = conn.keep_alive && conn.req_client_keep_alive;
    // The fixed portion includes the 29-byte RFC-style Date produced below.
    // Complete-tuple validation caps server.len at 64, so this addition cannot
    // overflow u32.
    range_int<0, 65> server_len;
    using Extent = range_int<0, 98 + 64 + 1>;
    Extent required;
    if (!server_len.try_set(policy.server.len.value()) ||
        !required.try_set((range_int{keep_alive ? 98u : 93u} + server_len).value()))
        return false;
    if (range_int{out_cap} < required.value()) return false;

    char date[32];
    const u32 date_len = strict_response_date(date, realtime_us());
    if (date_len != 29u) return false;

    Extent pos;
    auto put = [&](const void* data, u32 len) {
        Extent next;
        if ((data == nullptr && len != 0) || !next.try_set_at_most(pos + range_int{len}, required))
            return false;
        if (len != 0) {
            constexpr auto last_byte = range_constant<98 + 64 - 1>();
            __builtin_memmove(out + pos.min(last_byte).index(), data, len);
        }
        pos = next;
        return true;
    };
    auto put_lit = [&](const char* text) {
        Extent text_len;
        if (!text_len.try_set(__builtin_strlen(text))) return false;
        return put(text, text_len.to<unsigned>());
    };
    if (!put_lit("HTTP/1.1 204 No Content\r\nServer: ") ||
        !put(policy.server.ptr, server_len.to<u32>()) || !put_lit("\r\nDate: ") ||
        !put(date, date_len) || !put_lit("\r\nConnection: ") ||
        !put_lit(keep_alive ? "keep-alive\r\n\r\n" : "close\r\n\r\n") || pos != required.value())
        return false;
    return pos.to(out_len);
}

}  // namespace detail

// Generic strict local response materializer. This API intentionally carries
// no forwarding/failure vocabulary; the older failure-policy entry point below
// delegates to the representation serializer and remains byte-identical.
inline bool build_strict_local_response(const Connection& conn,
                                        const StrictLocalResponsePolicySpec& policy,
                                        bool suppress_body,
                                        u8* out,
                                        u32 out_cap,
                                        u32* out_len) {
    if (out_len != nullptr) *out_len = 0;
    if (!strict_local_response_policy_spec_valid(policy) ||
        suppress_body != (conn.req_method == std::to_underlying(LogHttpMethod::Head)) ||
        (suppress_body && policy.head_mode != StrictLocalResponseHeadMode::SuppressBody) ||
        (!suppress_body && conn.req_method == std::to_underlying(LogHttpMethod::Head)))
        return false;
    if (strict_local_response_policy_profile(policy) == StrictLocalResponseProfile::NoContent204)
        return detail::build_no_content204_response_bytes(
            conn, policy, suppress_body, out, out_cap, out_len);
    return build_bounded_local_response_bytes(conn, policy, suppress_body, out, out_cap, out_len);
}

inline bool build_failure_policy_response_from_spec(const Connection& conn,
                                                    const ForwardFailurePolicySpec& policy,
                                                    bool suppress_body,
                                                    u8* out,
                                                    u32 out_cap,
                                                    u32* out_len) {
    return build_bounded_local_response_bytes(conn, policy, suppress_body, out, out_cap, out_len);
}

template <typename Loop>
bool handle_configured_strict_local_response(Loop* loop,
                                             Connection& conn,
                                             const RouteConfig* config,
                                             u16 policy_id) {
    if (config == nullptr) {
        loop->close_conn(conn);
        return true;
    }
    const auto view = config->strict_local_response_view();
    return handle_configured_strict_local_response_in_scope(loop, conn, config, policy_id, view);
}

template <typename Loop>
bool handle_configured_strict_local_response_in_scope(
    Loop* loop,
    Connection& conn,
    const RouteConfig* config,
    u16 policy_id,
    const RouteConfig::StrictLocalResponseView& view) {
    auto fail_closed = [&]() {
        loop->close_conn(conn);
        return true;
    };
    if (!view.valid_for(config) || !config->strict_local_response_policy_id_is_owned(policy_id) ||
        !conn.req_strict_h1_complete ||
        conn.req_http_version != std::to_underlying(HttpVersion::Http11) || conn.req_malformed ||
        conn.req_header_end == 0 || conn.req_header_end > conn.recv_buf.len())
        return fail_closed();

    const auto method = static_cast<LogHttpMethod>(conn.req_method);
    if (method == LogHttpMethod::Other) return fail_closed();
    const u8 method_key = route_method_key(method);
    if (method_key == kRouteMethodInvalid || method_key == kRouteMethodAny ||
        method_key >= kStrictLocalResponseMethodSlots)
        return fail_closed();

    const auto& policy =
        config->strict_local_response_policies[range_int{policy_id}.template to<i64>() - 1];
    const bool is_head = method == LogHttpMethod::Head;
    if ((is_head && policy.head_mode != StrictLocalResponseHeadMode::SuppressBody) ||
        (!is_head && policy.head_mode != StrictLocalResponseHeadMode::Reject &&
         policy.head_mode != StrictLocalResponseHeadMode::SuppressBody))
        return fail_closed();

    conn.keep_alive =
        ordinary_local_response_may_persist(loop, conn, /*terminal_baseline=*/conn.keep_alive);

    u8 scratch[SlicePool::kSliceSize];
    unsigned cap = 0;
    if (!range_int{conn.send_buf.capacity()}.min(range_constant<sizeof(scratch)>()).to(&cap))
        return fail_closed();
    u32 response_len = 0;
    if (!build_strict_local_response(conn, policy, is_head, scratch, cap, &response_len))
        return fail_closed();
    conn.send_buf.reset();
    if (conn.send_buf.write(scratch, response_len) != response_len) return fail_closed();
    conn.throttle_down_bps = 0;
    conn.throttle_tat_ns = 0;
    conn.resp_status = policy.status_code;
    conn.transition_to_sending(&on_response_sent<Loop>);
    if (!client_send(loop, conn, conn.send_buf.data(), conn.send_buf.len()) && conn.fd >= 0)
        loop->close_conn(conn);
    return true;
}

template <typename Loop>
bool handle_configured_unmatched_response(Loop* loop, Connection& conn, const RouteConfig* config) {
    if (config == nullptr || !config->has_unmatched_metadata()) return false;
    const auto view = config->strict_local_response_view();
    if (!view.valid_for(config)) {
        loop->close_conn(conn);
        return true;
    }
    const auto method = static_cast<LogHttpMethod>(conn.req_method);
    const u8 method_key = route_method_key(method);
    if (method == LogHttpMethod::Other || method_key == kRouteMethodInvalid ||
        method_key == kRouteMethodAny || method_key >= kStrictLocalResponseMethodSlots) {
        loop->close_conn(conn);
        return true;
    }
    u16 policy_id = config->unmatched_policy_ids[method_key];
    if (policy_id == 0) policy_id = config->unmatched_policy_ids[kRouteMethodAny];
    if (policy_id == 0) return false;
    return handle_configured_strict_local_response_in_scope(loop, conn, config, policy_id, view);
}

inline bool build_failure_policy_response(const Connection& conn,
                                          const RouteConfig& config,
                                          bool suppress_body,
                                          u8* out,
                                          u32 out_cap,
                                          u32* out_len) {
    if (out_len != nullptr) *out_len = 0;
    if (conn.failure_policy_id == 0 || !config.failure_policy_id_is_valid(conn.failure_policy_id))
        return false;
    return build_failure_policy_response_from_spec(
        conn,
        config.failure_policies[range_int{conn.failure_policy_id}.template to<i64>() - 1],
        suppress_body,
        out,
        out_cap,
        out_len);
}

inline bool build_timeout_failure_policy_response(const Connection& conn,
                                                  const RouteConfig& config,
                                                  bool suppress_body,
                                                  u8* out,
                                                  u32 out_cap,
                                                  u32* out_len) {
    if (out_len != nullptr) *out_len = 0;
    if (conn.timeout_failure_policy_id == 0 ||
        !config.timeout_failure_policy_id_is_valid(conn.timeout_failure_policy_id))
        return false;
    return build_failure_policy_response_from_spec(
        conn,
        config.failure_policies[range_int{conn.timeout_failure_policy_id}.template to<i64>() - 1],
        suppress_body,
        out,
        out_cap,
        out_len);
}

inline bool fixed_upload_head_preconnect_failure_response_is_stable(
    const Connection& conn,
    const RouteConfig& config,
    const u8* response,
    u32 response_len,
    ResponseReadDeadlineProfile expected_profile =
        ResponseReadDeadlineProfile::FixedContentLengthUploadHeaderOnlyHead,
    bool require_normalized_date = false) {
    if ((expected_profile != ResponseReadDeadlineProfile::None &&
         conn.response_read_deadline_profile != expected_profile) ||
        response == nullptr || response_len == 0 ||
        !config.failure_policy_id_is_valid(conn.failure_policy_id))
        return false;
    const auto& policy =
        config.failure_policies[range_int{conn.failure_policy_id}.template to<i64>() - 1];
    HttpResponseParser parser;
    ParsedResponse parsed;
    parser.reset();
    parsed.reset();
    if (parser.parse(response, response_len, &parsed) != ParseStatus::Complete ||
        parser.header_end != response_len || parsed.version != HttpVersion::Http11 ||
        parsed.status_code != kStatusBadGateway || parsed.status_code != policy.status_code ||
        parsed.reason.len.value() != policy.reason.len.value() ||
        (parsed.reason.len.value() != 0 &&
         __builtin_memcmp(parsed.reason.ptr, policy.reason.ptr, parsed.reason.len.to_u64()) != 0) ||
        parsed.content_length_count != 1 || parsed.content_length != policy.body.len.value() ||
        parsed.chunked || parsed.headers_truncated)
        return false;

    decltype(parsed.header_count) server_count = 0;
    decltype(parsed.header_count) date_count = 0;
    decltype(parsed.header_count) content_type_count = 0;
    decltype(parsed.header_count) connection_count = 0;
    const bool keep_alive = conn.keep_alive && conn.req_client_keep_alive;
    for (decltype(parsed.header_count) i = 0; i < parsed.header_count; ++i) {
        const Header& header = parsed.headers[i];
        if (http_header_name_eq_ci(header.name.ptr, header.name.len.value(), "server", 6)) {
            if (server_count != 0) return false;
            server_count = 1;
            if (header.value.len.value() != policy.server.len.value() ||
                (policy.server.len.value() != 0 &&
                 __builtin_memcmp(
                     header.value.ptr, policy.server.ptr, policy.server.len.to_u64()) != 0))
                return false;
        } else if (http_header_name_eq_ci(header.name.ptr, header.name.len.value(), "date", 4)) {
            if (date_count != 0) return false;
            date_count = 1;
            if (require_normalized_date
                    ? !response_read_deadline_http_date_is_normalized(header.value)
                    : header.value.len.value() != 29)
                return false;
        } else if (http_header_name_eq_ci(
                       header.name.ptr, header.name.len.value(), "content-type", 12)) {
            if (content_type_count != 0) return false;
            content_type_count = 1;
            if (header.value.len.value() != policy.content_type.len.value() ||
                (policy.content_type.len.value() != 0 &&
                 __builtin_memcmp(header.value.ptr,
                                  policy.content_type.ptr,
                                  policy.content_type.len.to_u64()) != 0))
                return false;
        } else if (http_header_name_eq_ci(
                       header.name.ptr, header.name.len.value(), "connection", 10)) {
            if (connection_count != 0) return false;
            connection_count = 1;
            const char* expected = keep_alive ? "keep-alive" : "close";
            const u32 expected_len = keep_alive ? 10u : 5u;
            if (header.value.len.value() != range_int{expected_len}.value() ||
                __builtin_memcmp(header.value.ptr, expected, expected_len) != 0)
                return false;
        }
    }
    return server_count == 1 && date_count == 1 && content_type_count == 1 &&
           connection_count == 1 && parsed.keep_alive == keep_alive &&
           parsed.connection_close == !keep_alive;
}

template <typename Loop>
inline bool validated_preconnect_failure_owner_is_stable(Loop* loop,
                                                         const Connection& conn,
                                                         ValidatedPreconnectFailureSite site) {
    if constexpr (!requires(const Loop* candidate) {
                      candidate->backend.send_state[0];
                      candidate->backend.upstream_send_state[0];
                      candidate->conns[0];
                  }) {
        return false;
    } else {
        const RouteConfig* config = conn.request_config.config_ptr();
        const u16 bundle_id = conn.response_read_deadline_bundle_id;
        const bool tls_complete_get_owner =
            !conn.tls_active ||
            (response_read_deadline_tls_complete_get_profile_is_stable(conn) &&
             conn.response_read_deadline_state == ResponseReadDeadlineState::Validated &&
             conn.response_read_deadline_post_commit_phase ==
                 ResponseReadDeadlinePostCommitPhase::None &&
             conn.pipeline_depth == 0 && conn.http1_pipeline_request_generation == 0 &&
             conn.pipeline_stash_len == 0 && tls_recv_callback_is_current<Loop>(conn) &&
             conn.tls_pending_on_recv == nullptr);
        if (loop == nullptr || conn.id >= connection_capacity_of(*loop) ||
            &loop->conns[conn.id] != &conn || conn.fd < 0 || config == nullptr ||
            conn.state != ConnState::Proxying || conn.protocol != ConnProtocol::Http11 ||
            !tls_complete_get_owner || !conn.h2.empty() || conn.req_start_us == 0 ||
            conn.epoch_held || conn.is_health_probe ||
            conn.req_http_version != std::to_underlying(HttpVersion::Http11) ||
            !conn.req_strict_h1_complete || conn.req_client_has_transfer_encoding ||
            conn.req_client_has_te || conn.req_client_has_expect ||
            conn.req_client_has_upgrade_header || conn.req_malformed || conn.req_wants_upgrade ||
            conn.req_upgrade_is_websocket || conn.resp_upgrade_is_websocket ||
            conn.req_path_canon.ptr == nullptr || conn.pending_handler_fn != nullptr ||
            conn.handler_state != 0 || conn.pending_yield_kind != jit::YieldKind::Timer ||
            conn.resume_event_kind != jit::YieldKind::Timer || conn.resume_event_result != 0 ||
            conn.handler_ctx !=
                reinterpret_cast<const jit::HandlerCtx*>(conn.handler_ctx_storage) ||
            conn.yield_armed || conn.yield_timeout_armed || conn.throttle_paused ||
            conn.throttle_down_bps != 0 || conn.throttle_tat_ns != 0 || conn.recv_paused_for_send ||
            conn.recv_pause_cancel_pending || conn.recv_pause_rearm_pending ||
            conn.resp_status != 0 || conn.resp_body_mode != BodyMode::None ||
            conn.resp_body_remaining != 0 || conn.resp_body_sent != 0 ||
            conn.upstream_send_len != 0 || conn.upstream_recv_buf.len() != 0 ||
            conn.upstream_start_us == 0 ||
            conn.response_read_deadline_state != ResponseReadDeadlineState::Validated ||
            conn.response_read_deadline_owner_generation == 0 ||
            conn.response_read_deadline_owner_generation !=
                conn.response_read_deadline_generation ||
            conn.response_read_deadline_upstream_episode != 0 ||
            conn.response_read_deadline_progress_generation != 0 ||
            conn.response_read_deadline_progress_episode != 0 ||
            conn.response_read_deadline_progress_bytes != 0 ||
            conn.response_read_deadline_post_commit_phase !=
                ResponseReadDeadlinePostCommitPhase::None ||
            conn.response_read_deadline_first_batch ||
            conn.response_read_deadline_send_owner_active ||
            conn.response_read_deadline_send_close_target_owned ||
            conn.response_read_deadline_send_close_cancel_owned ||
            conn.response_read_deadline_profile == ResponseReadDeadlineProfile::None ||
            conn.response_read_deadline_method != conn.req_method ||
            !response_read_deadline_route_method_matches(
                conn.req_method, conn.response_read_deadline_route_method) ||
            !config->policy_bundle_id_is_valid(bundle_id))
            return false;
        const auto& bundle = config->policy_bundles[range_int{bundle_id}.template to<i64>() - 1];
        if (!response_read_timeout_seconds_valid(bundle.response_read_timeout_seconds) ||
            bundle.response_read_timeout_seconds != conn.response_read_deadline_seconds ||
            bundle.response_buffering != conn.response_read_deadline_buffering ||
            bundle.response_policy_id != conn.response_policy_id ||
            bundle.failure_policy_id != conn.failure_policy_id ||
            bundle.timeout_failure_policy_id != conn.timeout_failure_policy_id ||
            !config->response_policy_id_is_valid(bundle.response_policy_id) ||
            !config->failure_policy_id_is_valid(bundle.failure_policy_id) ||
            !config->timeout_failure_policy_id_is_valid(bundle.timeout_failure_policy_id) ||
            !complete_content_length_request_policy_owner_is_stable(
                conn, conn.response_read_deadline_upload))
            return false;
        const auto& response =
            config->response_policies[range_int{bundle.response_policy_id}.template to<i64>() - 1];
        const auto& failure =
            config->failure_policies[range_int{bundle.failure_policy_id}.template to<i64>() - 1];
        const auto& timeout =
            config
                ->failure_policies[range_int{bundle.timeout_failure_policy_id}.template to<i64>() -
                                   1];
        if (!admitted_response_policy_valid(response) ||
            !admitted_forward_failure_policy_valid(failure) ||
            !admitted_forward_timeout_failure_policy_valid(timeout) ||
            response.version != ResponsePolicyVersion::Http11 ||
            response.framing != ResponsePolicyFraming::ContentLength ||
            response.connection != ResponsePolicyConnection::Request ||
            failure.version != ForwardFailurePolicyVersion::Http11 ||
            failure.status_code != kStatusBadGateway ||
            failure.connection != ForwardFailurePolicyConnection::Request ||
            timeout.version != ForwardFailurePolicyVersion::Http11 ||
            timeout.connection != ForwardFailurePolicyConnection::Request)
            return false;
        RouteParam params[kMaxRouteParams]{};
        u32 param_count = 0;
        const u8 method_key = route_method_key(static_cast<LogHttpMethod>(conn.req_method));
        const RouteEntry* route = config->match_canonical(conn.req_path_canon,
                                                          method_key,
                                                          params,
                                                          &param_count,
                                                          kMaxRouteParams,
                                                          conn.routing_host());
        const bool pipeline_generation_stable =
            http1_pipeline_request_generation_preconnect_is_stable(
                conn,
                conn.response_read_deadline_upload,
                conn.response_read_deadline_profile,
                conn.response_read_deadline_buffering,
                conn.response_read_deadline_method,
                conn.response_read_deadline_route_method);
        if (route == nullptr || route->action != RouteAction::JitHandler || route->fn == nullptr ||
            route->needs_req_body || route->rate_limit.count != 0 ||
            route->throttle_down_bps != 0 || route->request_body_limit != 0 ||
            route->http_cache_ttl != 0 || route->ws_terminate ||
            !forward_preflight_mode_can_own_runtime_deadline(route->forward_preflight_mode) ||
            route->preflight_forward_policy_bundle_id != bundle_id ||
            route->method != conn.response_read_deadline_route_method ||
            conn.upstream_idx >= config->upstream_count ||
            config->upstreams[conn.upstream_idx].addr_count != 1 ||
            config->upstreams[conn.upstream_idx].addrs[0].sin_family != AF_INET ||
            config->upstreams[conn.upstream_idx].max_inflight != 0 || conn.upstream_attempts != 1 ||
            conn.upstream_backend_idx != 0 || !valid_upstream_episode(conn.upstream_episode) ||
            conn.upstream_episode_quarantined || conn.upstream_reused || conn.upstream_slot_held ||
            conn.upstream_abandoned || conn.upstream_keep_alive || conn.request_upload_complete ||
            conn.upstream_request_incomplete || conn.proxy_resp_started ||
            conn.resp_body_sent != 0 || conn.send_progress != 0 || conn.send_armed ||
            conn.on_send != nullptr || conn.upstream_send_armed || conn.upstream_recv_armed ||
            conn.upstream_recv_paused_for_send || conn.upstream_recv_pause_cancel_pending ||
            conn.upstream_recv_pause_rearm_pending || conn.upstream_recv_cancel_inflight ||
            conn.upstream_retirement_active || conn.upstream_retirement_target_owned != 0 ||
            conn.upstream_retirement_cancel_owned != 0 ||
            conn.upstream_retirement_cancel_retry != 0 || conn.upstream_close_episode != 0 ||
            conn.upstream_close_target_owned != 0 || conn.upstream_close_cancel_owned != 0 ||
            conn.upstream_close_pause_cancel_owned || conn.idle_return_fd >= 0 ||
            conn.idle_return_config.pinned() || conn.close_after_idle_return ||
            conn.request_policy_body_pending || conn.pending_forward_upstream_id != 0 ||
            conn.pending_forward_request_policy_id != 0 ||
            conn.pending_forward_response_policy_id != 0 ||
            conn.pending_forward_failure_policy_id != 0 ||
            conn.pending_forward_timeout_failure_policy_id != 0 || conn.target_transform_recorded ||
            conn.req_path_overridden || conn.req_header_override_count != 0 ||
            conn.req_header_override_overflow || conn.resp_header_mutation_count != 0 ||
            conn.resp_header_mutation_pending_count != 0 ||
            conn.resp_header_mutation_pending_overflow || conn.resp_header_mutation_overflow ||
            conn.response_mutations_snapshotted || conn.retry_req_send_len != 0 ||
            !pipeline_generation_stable || conn.pipeline_stash_len != 0 ||
            conn.response_header_buf.is_released() || !conn.response_header_buf.valid() ||
            conn.response_header_buf.len() != 0 ||
            loop->backend.send_state[conn.id].remaining != 0 ||
            loop->backend.upstream_send_state[conn.id].remaining != 0)
            return false;
        const bool complete_buffering = forward_response_buffering_uses_content_length_machinery(
            conn.response_read_deadline_buffering);
        const bool fixed_upload =
            response_read_deadline_profile_is_fixed_upload(conn.response_read_deadline_profile);
        const bool fixed_upload_head =
            conn.response_read_deadline_profile ==
            ResponseReadDeadlineProfile::FixedContentLengthUploadHeaderOnlyHead;
        if (!response_read_deadline_persistence_owner_is_stable(conn,
                                                                conn.response_read_deadline_upload))
            return false;
        if (fixed_upload) {
            const auto& proof = conn.response_read_deadline_upload;
            ResponseReadDeadlineFixedUploadRequest rewritten{};
            range_int<0, __int128_t{UINT16_MAX} + 1> route_span;
            if (!route_span.try_set(route - config->routes)) return false;
            const u16 route_index = route_span.to<u16>();
            if (proof.handler_generation == 0 || proof.handler_generation != conn.handler_gen ||
                proof.route_index != route_index || proof.route_fn != route->fn ||
                proof.upstream_id != conn.upstream_idx ||
                proof.request_policy_id != conn.request_policy_id || proof.raw_header_end == 0 ||
                proof.raw_content_length == 0 ||
                range_int{proof.raw_total_length}.template to<i64>() !=
                    range_int{proof.raw_header_end}.template to<i64>() +
                        range_int{proof.raw_content_length}.template to<i64>() ||
                proof.rewritten_header_end == 0 ||
                range_int{proof.rewritten_total_length}.template to<i64>() !=
                    range_int{proof.rewritten_header_end}.template to<i64>() +
                        range_int{proof.raw_content_length}.template to<i64>() ||
                proof.expected_upload_length != proof.rewritten_total_length ||
                proof.upload_episode != 0 || proof.downstream_close ||
                (fixed_upload_head
                     ? !fixed_upload_head_request_policy_is_admitted(conn.request_policy_id)
                     : conn.request_policy_id !=
                           std::to_underlying(RequestPolicyId::Http11FixedStrip)) ||
                !inspect_response_read_deadline_fixed_upload_request(
                    conn,
                    conn.response_read_deadline_profile,
                    conn.response_read_deadline_buffering,
                    &rewritten) ||
                rewritten.header_end != proof.rewritten_header_end ||
                rewritten.content_length != proof.raw_content_length ||
                rewritten.total_length != proof.rewritten_total_length ||
                conn.req_header_end != proof.rewritten_header_end ||
                conn.req_content_length != range_int{proof.raw_content_length}.value() ||
                conn.req_initial_send_len != range_int{proof.rewritten_total_length}.value() ||
                conn.recv_buf.len() != proof.rewritten_total_length ||
                conn.req_body_mode != BodyMode::ContentLength || conn.req_body_remaining != 0 ||
                !conn.request_body_fully_buffered || conn.req_body_streamed ||
                (fixed_upload_head
                     ? (complete_buffering ||
                        conn.req_method != std::to_underlying(LogHttpMethod::Head) ||
                        !conn.response_policy_suppress_body || !conn.failure_policy_suppress_body ||
                        response.head_mode != ResponsePolicyHeadMode::SuppressBody ||
                        failure.head_mode != FailurePolicyHeadMode::SuppressBody ||
                        timeout.head_mode != FailurePolicyHeadMode::SuppressBody)
                     : (!complete_buffering || conn.response_policy_suppress_body ||
                        conn.failure_policy_suppress_body ||
                        response.head_mode != ResponsePolicyHeadMode::Reject ||
                        failure.head_mode != FailurePolicyHeadMode::Reject ||
                        timeout.head_mode != FailurePolicyHeadMode::Reject)))
                return false;
        } else if (response_read_deadline_profile_suppresses_head(
                       conn.response_read_deadline_profile)) {
            if (conn.req_method != std::to_underlying(LogHttpMethod::Head) ||
                conn.req_client_has_content_length || conn.req_body_mode != BodyMode::None ||
                conn.req_body_remaining != 0 || conn.request_body_fully_buffered ||
                conn.req_body_streamed || !conn.response_policy_suppress_body ||
                !conn.failure_policy_suppress_body ||
                response.head_mode != ResponsePolicyHeadMode::SuppressBody ||
                failure.head_mode != FailurePolicyHeadMode::SuppressBody ||
                timeout.head_mode != FailurePolicyHeadMode::SuppressBody)
                return false;
        } else if (conn.response_read_deadline_profile ==
                   ResponseReadDeadlineProfile::BodylessNonHeadContentLengthZero) {
            if (!response_read_deadline_non_head_method_admitted(conn.req_method) ||
                conn.req_client_has_content_length || conn.req_body_mode != BodyMode::None ||
                conn.req_body_remaining != 0 || conn.request_body_fully_buffered ||
                conn.req_body_streamed || conn.response_policy_suppress_body ||
                conn.failure_policy_suppress_body ||
                response.head_mode != ResponsePolicyHeadMode::Reject ||
                failure.head_mode != FailurePolicyHeadMode::Reject ||
                timeout.head_mode != FailurePolicyHeadMode::Reject)
                return false;
            const auto& proof = conn.response_read_deadline_upload;
            if (proof.raw_total_length != 0) {
                const bool exact =
                    range_int{conn.recv_buf.len()}.value() == conn.req_initial_send_len;
                const bool coalesced =
                    range_int{conn.recv_buf.len()}.value() > conn.req_initial_send_len;
                if ((!exact && !coalesced) ||
                    !response_read_deadline_coalesced_get_phase1_proof_is_stable(
                        conn,
                        proof,
                        /*allow_retired_episode=*/false,
                        /*require_upload_episode=*/false) ||
                    conn.pipeline_stash_len != 0)
                    return false;
            }
        } else {
            return false;
        }
        // Usually io_uring's original multishot downstream Recv remains live
        // while the synchronous JIT Forward path selects and connects the
        // upstream.  A positive terminal CQE is also valid: dispatch consumes
        // that Recv's armed flag and pending count before invoking this request
        // callback.  Accept exactly those two ownership shapes, never a mixed
        // flag/count pair or an additional owner.  The callback slot is already
        // clear for bodyless/HEAD requests.  A fixed upload reaches SocketCreate
        // from its body-recv callback and therefore retains that exact callback
        // until set_slots publishes ConnectSubmit.
        const bool live_downstream_recv = conn.recv_armed && conn.pending_ops == 1u;
        const bool terminal_downstream_recv_consumed = !conn.recv_armed && conn.pending_ops == 0u;
        if (!live_downstream_recv && !terminal_downstream_recv_consumed) return false;
        if (site == ValidatedPreconnectFailureSite::SocketCreate) {
            const bool recv_slot_matches =
                fixed_upload ? conn.on_recv == &on_request_policy_body_recvd<Loop>
                             : (conn.tls_active ? tls_recv_callback_is_current<Loop>(conn)
                                                : conn.on_recv == nullptr);
            if (conn.upstream_fd >= 0 || conn.on_upstream_recv != nullptr ||
                conn.on_upstream_send != nullptr || conn.upstream_connect_armed ||
                !recv_slot_matches || (conn.tls_active && conn.tls_pending_on_recv != nullptr))
                return false;
        } else {
            const bool recv_slot_matches = conn.tls_active
                                               ? tls_recv_callback_is_current<Loop>(conn)
                                               : conn.on_recv == nullptr;
            if (conn.upstream_fd < 0 || conn.on_upstream_send != &on_upstream_connected<Loop> ||
                conn.on_upstream_recv != nullptr || !recv_slot_matches ||
                (conn.tls_active && conn.tls_pending_on_recv != nullptr) ||
                conn.upstream_connect_armed)
                return false;
        }
        return true;
    }
}

template <typename Loop>
inline void respond_validated_preconnect_failure(Loop* loop,
                                                 Connection& conn,
                                                 ValidatedPreconnectFailureSite site) {
    const auto fail_closed = [&]() {
        if (conn.fd >= 0) loop->close_conn(conn);
    };
    if (!validated_preconnect_failure_owner_is_stable(loop, conn, site)) {
        fail_closed();
        return;
    }

    // Fold the shard's graceful-drain state into the persistence decision
    // before serializing the connect-failure policy, exactly as
    // handle_configured_strict_local_response_in_scope already does through
    // ordinary_local_response_may_persist for the configured local-response
    // path. Otherwise a shard that starts draining while this connect
    // attempt is still outstanding would serialize a response that omits
    // `connection: close` (or sends `keep-alive`) and then still close the
    // downstream socket in on_validated_preconnect_failure_sent, so the
    // client would see persistence advertised and then an unexpected EOF.
    conn.keep_alive =
        ordinary_local_response_may_persist(loop, conn, /*terminal_baseline=*/conn.keep_alive);

    u8 scratch[SlicePool::kSliceSize];
    u32 response_len = 0;
    if (!build_failure_policy_response(conn,
                                       *conn.request_config.config_ptr(),
                                       conn.failure_policy_suppress_body,
                                       scratch,
                                       sizeof(scratch),
                                       &response_len) ||
        response_len == 0 ||
        range_int{response_len}.value() > conn.response_header_buf.capacity() ||
        (conn.response_read_deadline_profile ==
             ResponseReadDeadlineProfile::FixedContentLengthUploadHeaderOnlyHead &&
         !fixed_upload_head_preconnect_failure_response_is_stable(
             conn, *conn.request_config.config_ptr(), scratch, response_len))) {
        fail_closed();
        return;
    }

    // Everything above (besides the keep_alive persistence decision folded in
    // just above, which fail_closed()'s unconditional close makes moot on any
    // failure branch) is read-only, including serialization. There is no
    // connect CQE owner at either site, so the never-armed deadline and local fd
    // can now be neutralized without a tombstone or health episode.
    if constexpr (requires(Loop* candidate, Connection& c) {
                      candidate->disarm_response_read_deadline(c);
                  }) {
        loop->disarm_response_read_deadline(conn);
    } else {
        fail_closed();
        return;
    }
    // build_failure_policy_response above only succeeds for a valid, owned
    // failure_policy_id: the client received that policy's status (e.g. the
    // Envoy 503 connect-failure layout), so bookkeeping must match it rather
    // than assume the legacy 502 shape.
    const u16 policy_status =
        conn.request_config.config_ptr()
            ->failure_policies[range_int{conn.failure_policy_id}.template to<i64>() - 1]
            .status_code;
    conn.clear_slots();
    conn.upstream_abandoned = true;
    conn.upstream_keep_alive = false;
    conn.upstream_start_us = 0;
    detach_upstream_close(loop, conn);
    release_upstream_slot(loop, conn);
    conn.response_header_buf.reset();
    if (conn.response_header_buf.write(scratch, response_len) != response_len) {
        fail_closed();
        return;
    }
    conn.resp_status = policy_status;
    conn.resp_body_mode = BodyMode::None;
    conn.resp_body_remaining = 0;
    conn.resp_body_sent = response_len;
    conn.transition_to_sending(&on_validated_preconnect_failure_sent<Loop>);
    if constexpr (requires(Loop* candidate, Connection& c, const u8* data, u32 len) {
                      candidate->submit_staged_local_response(c, data, len);
                  }) {
        if (!loop->submit_staged_local_response(
                conn, conn.response_header_buf.data(), conn.response_header_buf.len()))
            fail_closed();
    } else {
        fail_closed();
    }
}

template <typename Loop>
inline bool validated_connect_completion_failure_owner_is_stable(Loop* loop,
                                                                 const Connection& conn,
                                                                 const IoEvent& ev) {
    return validated_preconnect_failure_owner_is_stable(
               loop, conn, ValidatedPreconnectFailureSite::ConnectSubmit) &&
           ev.type == IoEventType::UpstreamConnect && ev.result < 0 && ev.aux == 0 && !ev.more &&
           ev.conn_id == conn.id && valid_upstream_episode(ev.upstream_episode) &&
           ev.upstream_episode == conn.upstream_episode && !conn.upstream_connect_armed;
}

template <typename Loop>
inline void respond_validated_connect_completion_failure(Loop* loop,
                                                         Connection& conn,
                                                         const IoEvent& ev) {
    const auto fail_closed = [&]() {
        if (conn.fd >= 0) loop->close_conn(conn);
    };
    if (!validated_connect_completion_failure_owner_is_stable(loop, conn, ev)) {
        fail_closed();
        return;
    }

    // Fold the shard's graceful-drain state into the persistence decision
    // before serializing the connect-failure policy -- see the identical
    // comment in respond_validated_preconnect_failure above.
    conn.keep_alive =
        ordinary_local_response_may_persist(loop, conn, /*terminal_baseline=*/conn.keep_alive);

    u8 scratch[SlicePool::kSliceSize];
    u32 response_len = 0;
    if (!build_failure_policy_response(conn,
                                       *conn.request_config.config_ptr(),
                                       conn.failure_policy_suppress_body,
                                       scratch,
                                       sizeof(scratch),
                                       &response_len) ||
        response_len == 0 ||
        range_int{response_len}.value() > conn.response_header_buf.capacity() ||
        (conn.response_read_deadline_profile ==
             ResponseReadDeadlineProfile::FixedContentLengthUploadHeaderOnlyHead &&
         !fixed_upload_head_preconnect_failure_response_is_stable(
             conn, *conn.request_config.config_ptr(), scratch, response_len))) {
        fail_closed();
        return;
    }

    // Dispatch has already consumed the only Connect pending owner and cleared
    // upstream_connect_armed.  Publish a zero-target tombstone for that exact
    // completed episode before any health or response state changes.  A late
    // duplicate is then swallowed by the retirement consumer without stealing
    // downstream pending ownership or reaching this callback again.
    if constexpr (requires(Loop* candidate, Connection& c) {
                      candidate->advance_upstream_retirement_tombstone(c);
                  }) {
        if (!loop->advance_upstream_retirement_tombstone(conn)) {
            fail_closed();
            return;
        }
    } else {
        fail_closed();
        return;
    }

    record_passive_connect_result(loop, conn.request_config.config_ptr(), conn, ev.result);

    if constexpr (requires(Loop* candidate, Connection& c) {
                      candidate->disarm_response_read_deadline(c);
                  }) {
        loop->disarm_response_read_deadline(conn);
    } else {
        fail_closed();
        return;
    }
    // build_failure_policy_response above only succeeds for a valid, owned
    // failure_policy_id: the client received that policy's status (e.g. the
    // Envoy 503 connect-failure layout), so bookkeeping must match it rather
    // than assume the legacy 502 shape.
    const u16 policy_status =
        conn.request_config.config_ptr()
            ->failure_policies[range_int{conn.failure_policy_id}.template to<i64>() - 1]
            .status_code;
    conn.clear_slots();
    conn.upstream_abandoned = true;
    conn.upstream_keep_alive = false;
    conn.upstream_start_us = 0;
    detach_upstream_close(loop, conn);
    release_upstream_slot(loop, conn);
    conn.response_header_buf.reset();
    if (conn.response_header_buf.write(scratch, response_len) != response_len) {
        fail_closed();
        return;
    }
    conn.resp_status = policy_status;
    conn.resp_body_mode = BodyMode::None;
    conn.resp_body_remaining = 0;
    conn.resp_body_sent = response_len;
    conn.transition_to_sending(&on_validated_preconnect_failure_sent<Loop>);
    if constexpr (requires(Loop* candidate, Connection& c, const u8* data, u32 len) {
                      candidate->submit_staged_local_response(c, data, len);
                  }) {
        if (!loop->submit_staged_local_response(
                conn, conn.response_header_buf.data(), conn.response_header_buf.len()))
            fail_closed();
    } else {
        fail_closed();
    }
}

template <typename Loop>
void on_validated_preconnect_failure_sent(void* lp, Connection& conn, IoEvent ev) {
    auto* loop = static_cast<Loop*>(lp);
    const u32 response_len = conn.response_header_buf.len();
    if (ev.type != IoEventType::Send || ev.result <= 0 ||
        range_int{ev.result}.value() != range_int{response_len}.value() || response_len == 0 ||
        conn.response_read_deadline_state != ResponseReadDeadlineState::None ||
        conn.upstream_fd >= 0 || conn.on_send != &on_validated_preconnect_failure_sent<Loop>) {
        loop->close_conn(conn);
        return;
    }
    conn.clear_slots();
    on_request_complete(loop, conn, conn.resp_status, response_len);
    loop->epoch_leave();
    conn.response_header_buf.reset();
    conn.send_buf.reset();
    if (loop->is_draining() || !conn.keep_alive) {
        close_conn_after_complete_response(loop, conn);
        return;
    }
    const PipelineTransitionResult kTransition = pipeline_shift(conn);
    if (kTransition == PipelineTransitionResult::Advanced) {
        pipeline_dispatch<Loop>(loop, conn);
        return;
    }
    if (kTransition == PipelineTransitionResult::LimitExceeded) {
        loop->close_conn(conn);
        return;
    }
    conn.pipeline_depth = 0;
    conn.http1_pipeline_boundary_owners_settled = false;
    conn.reset_request_receive_buffer();
    conn.transition_to_reading_header(&on_header_received<Loop>);
    if (!loop->submit_recv(conn)) loop->close_conn(conn);
}

template <typename Loop>
inline void respond_upstream_connect_failure(Loop* loop,
                                             Connection& conn,
                                             bool fresh_connect_failure) {
    // A fresh, policy-free connect completion historically keeps the failed
    // upstream fd owned by the connection until the downstream legacy 502
    // send retires.  Besides preserving fd/send distinction, this lets
    // on_response_sent perform the single ordinary close_conn teardown.  The
    // preconnect and custom-policy paths still detach immediately.
    const bool retain_upstream_until_response =
        fresh_connect_failure && conn.failure_policy_id == 0;
    if constexpr (requires(Loop* candidate, Connection& c) {
                      candidate->disarm_response_read_deadline(c);
                  }) {
        loop->disarm_response_read_deadline(conn);
    } else {
        conn.clear_response_read_deadline();
        conn.response_read_deadline_first_batch = false;
    }
    conn.upstream_abandoned = true;
    conn.upstream_keep_alive = false;
    conn.upstream_start_us = 0;
    conn.set_slots(nullptr, nullptr, nullptr, nullptr);
    if (!retain_upstream_until_response) {
        if constexpr (requires { loop->discard_upstream_send(conn); }) {
            loop->discard_upstream_send(conn);
        }
        detach_upstream_close(loop, conn);
        release_upstream_slot(loop, conn);
    }

    bool serialized = false;
    u16 policy_status = kStatusBadGateway;
    if (conn.failure_policy_id != 0 && conn.request_config.config_ptr() != nullptr) {
        // Fold the shard's graceful-drain state into the persistence decision
        // before serializing the connect-failure policy -- see the identical
        // comment in respond_validated_preconnect_failure above. on_response_sent
        // closes the downstream socket whenever the loop is draining, so the
        // serialized bytes must not advertise persistence in that case.
        conn.keep_alive =
            ordinary_local_response_may_persist(loop, conn, /*terminal_baseline=*/conn.keep_alive);
        // Build off-buffer so a capacity/date failure cannot publish a partial
        // policy response or accidentally fall through to the legacy body.
        u8 scratch[SlicePool::kSliceSize];
        u32 serialized_len = 0;
        if (build_failure_policy_response(conn,
                                          *conn.request_config.config_ptr(),
                                          conn.failure_policy_suppress_body,
                                          scratch,
                                          sizeof(scratch),
                                          &serialized_len) &&
            range_int{serialized_len}.value() <= conn.send_buf.capacity()) {
            conn.send_buf.reset();
            serialized = conn.send_buf.write(scratch, serialized_len) == serialized_len;
        }
        if (serialized) {
            // The client received whatever status the selected policy
            // serialized (e.g. a 503 Envoy connect-failure layout); bookkeeping
            // must match the wire response, not the legacy 502 fallback.
            policy_status =
                conn.request_config.config_ptr()
                    ->failure_policies[range_int{conn.failure_policy_id}.template to<i64>() - 1]
                    .status_code;
        }
    }
    if (!serialized) {
        // A selected policy is never silently approximated by the legacy
        // 11-byte response.  The fallback remains for policy-free Forward.
        if (conn.failure_policy_id != 0) {
            loop->close_conn(conn);
            return;
        }
        bool mutation_failure = false;
        if (fresh_connect_failure && conn.failure_policy_id == 0 &&
            (conn.resp_header_mutation_count != 0 || conn.resp_header_mutation_overflow)) {
            mutation_failure = true;
            // Forward snapshots may anchor request-derived mutation values in
            // send_buf. Stabilize them before resetting that buffer for the
            // synthetic response; otherwise CORS values could dangle or be
            // overwritten while the 502 is formatted.
            const u8* source =
                conn.response_mutations_snapshotted ? conn.send_buf.data() : conn.recv_buf.data();
            const u32 source_len =
                conn.response_mutations_snapshotted ? conn.send_buf.len() : conn.recv_buf.len();
            if (!conn.resp_header_mutation_overflow && conn.response_header_buf.valid() &&
                conn.stabilize_response_mutations(source, source_len)) {
                constexpr u32 kMaxEffectiveHeaders =
                    (range_constant<RouteConfig::kMaxHeadersPerSet>() +
                     range_constant<Connection::kMaxRespHeaderMutations>())
                        .to<decltype(Connection::local_response_size)>();
                ResponseHeaderKV headers[kMaxEffectiveHeaders];
                u32 header_count = 0;
                if (collect_effective_response_headers(conn,
                                                       conn.request_config.config_ptr(),
                                                       0,
                                                       headers,
                                                       kMaxEffectiveHeaders,
                                                       &header_count)) {
                    const char* body = "Bad Gateway";
                    const u32 body_len = sizeof("Bad Gateway") - 1;
                    const bool formatted =
                        format_response_with_body_and_headers(conn,
                                                              502,
                                                              body,
                                                              body_len,
                                                              headers,
                                                              header_count,
                                                              false,
                                                              true,
                                                              false,
                                                              http1_request_is_head(conn),
                                                              http1_request_is_head(conn));
                    serialized = true;
                    mutation_failure = false;
                    if (!formatted) policy_status = 500;
                }
            }
        }
        if (mutation_failure) {
            conn.send_buf.reset();
            conn.keep_alive = false;
            conn.resp_status = kStatusInternalServerError;
            format_static_response(conn, 500, /*keep_alive=*/false, http1_request_is_head(conn));
            policy_status = 500;
            serialized = true;
        }
        if (serialized) {
            // The legacy 502 formatter above is policy-free and preserves the
            // request-derived committed chain-after headers.
        } else if (http1_request_is_head(conn)) {
            conn.send_buf.reset();
            format_static_response(conn, 502, /*keep_alive=*/false, /*headers_only=*/true);
        } else {
            static constexpr char k502[] =
                "HTTP/1.1 502 Bad Gateway\r\n"
                "Content-Length: 11\r\n"
                "Connection: close\r\n"
                "\r\n"
                "Bad Gateway";
            conn.send_buf.reset();
            if (conn.send_buf.write(reinterpret_cast<const u8*>(k502), sizeof(k502) - 1) !=
                sizeof(k502) - 1) {
                loop->close_conn(conn);
                return;
            }
        }
        conn.keep_alive = false;
    }
    conn.resp_status = policy_status;
    conn.transition_to_sending(&on_response_sent<Loop>);
    send_terminal_response(loop, conn);
}

inline bool strict_response_forbidden(Str name) {
    if (response_policy_name_eq(name, "keep-alive") || response_policy_name_eq(name, "te") ||
        response_policy_name_eq(name, "trailer") ||
        response_policy_name_eq(name, "transfer-encoding") ||
        response_policy_name_eq(name, "upgrade") ||
        response_policy_name_eq(name, "proxy-connection") ||
        response_policy_name_eq(name, "location") || response_policy_name_eq(name, "refresh") ||
        response_policy_name_eq(name, "last-modified"))
        return true;
    if (name.len.value() >= 8 && http_header_name_eq_ci(name.ptr, 8, "x-accel-", 8)) return true;
    return false;
}

inline u32 strict_response_dec(char* out, u32 value) {
    char scratch[kFormatIntegerBufferSize];
    const auto digits = format_integer(range_int{value}.value(), scratch);
    range_int<1, 11> size;
    if (!size.try_set(digits.len.value())) return 0;
    __builtin_memcpy(out, digits.ptr, size.to_u64());
    return size.to<decltype(value)>();
}

inline u32 strict_response_date(char* out, u64 now_us) {
    // HTTP dates have second precision. Each shard runs on one thread, so
    // reuse that thread's formatted second without sharing mutable state.
    struct DateCache {
        time_t second = 0;
        char bytes[29]{};
        bool valid = false;
    };
    static thread_local DateCache cache{};
    time_t second;
    if (!bounded_quotient<1'000'000>(now_us).try_to_signed(&second)) return 0;
    if (cache.valid && cache.second == second) {
        __builtin_memcpy(out, cache.bytes, sizeof(cache.bytes));
        return sizeof(cache.bytes);
    }
    static constexpr const char* kWeek[] = {"Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"};
    static constexpr const char* kMonth[] = {
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"};
    struct tm tm;
    if (gmtime_r(&second, &tm) == nullptr) return 0;
    char* p = out;
    auto two = [&](int v) {
        range_int<0, 100> bounded;
        if (!bounded.try_set(v)) bounded = {};
        *p++ = last_decimal_digit(bounded.divided_by<10>().to_u64());
        *p++ = last_decimal_digit(bounded.to_u64());
    };
    for (const char* s = kWeek[tm.tm_wday]; *s; ++s) *p++ = *s;
    *p++ = ',';
    *p++ = ' ';
    two(tm.tm_mday);
    *p++ = ' ';
    for (const char* s = kMonth[tm.tm_mon]; *s; ++s) *p++ = *s;
    *p++ = ' ';
    range_int<0, 10000> year;
    if (!year.try_set((range_int{tm.tm_year} + range_constant<1900>()).value())) return 0;
    *p++ = last_decimal_digit(year.divided_by<1000>().to_u64());
    *p++ = last_decimal_digit(year.divided_by<100>().to_u64());
    *p++ = last_decimal_digit(year.divided_by<10>().to_u64());
    *p++ = last_decimal_digit(year.to_u64());
    *p++ = ' ';
    two(tm.tm_hour);
    *p++ = ':';
    two(tm.tm_min);
    *p++ = ':';
    two(tm.tm_sec);
    *p++ = ' ';
    *p++ = 'G';
    *p++ = 'M';
    *p++ = 'T';
    range_int<0, __int128_t{UINT32_MAX} + 1> len;
    if (!len.try_set(p - out)) return 0;
    if (len.value() == range_constant<sizeof(cache.bytes)>().value()) {
        __builtin_memcpy(cache.bytes, out, sizeof(cache.bytes));
        cache.second = second;
        cache.valid = true;
    }
    return len.to<decltype(UINT32_MAX)>();
}

[[nodiscard]] inline bool redirect_name_eq(Str name, const char* literal, i64 literal_len) {
    return name.len.value() == literal_len &&
           http_header_name_eq_ci(name.ptr, name.len.value(), literal, literal_len);
}

namespace detail {
[[nodiscard]] inline Str trim_response_ows(Str raw, bool trim_trailing) {
    if (!raw.ptr || raw.len == 0) return raw;
    range_int<0, INT64_MAX> start;
    auto end = raw.len;
    constexpr auto one = range_constant<1>();
    const auto last_byte = end.max(one) - one;
    while (header_ows(byte_value(raw.ptr[start.index()]))) {
        if (!start.try_set_at_most(start + one, last_byte)) return {raw.ptr + raw.len.index(), 0};
    }
    while (trim_trailing && end > start.value()) {
        const auto last = end.max(one) - one;
        if (!header_ows(byte_value(raw.ptr[last.index()]))) break;
        end = last;
    }
    return {raw.ptr + start.index(), (end - start).max(range_constant<0>())};
}
}  // namespace detail

[[nodiscard]] inline bool redirect_connection_close(Str value) {
    const auto trimmed = detail::trim_response_ows(value, true);
    return http_header_name_eq_ci(trimmed.ptr, trimmed.len.value(), "close", 5);
}

inline bool redirect_legacy_authority_matches_listener(const RedirectAuthorityView& authority,
                                                       u16 actual_port) {
    return actual_port != 0 && (!authority.has_port || authority.port == actual_port);
}

[[nodiscard]] inline bool redirect_origin_request_valid(const Connection& conn,
                                                        bool require_listener_port_match,
                                                        ParsedRequest* out_req,
                                                        i64* out_target_start,
                                                        i64* out_path_len,
                                                        i64* out_query_len,
                                                        RedirectAuthorityView* out_authority) {
    if (out_req == nullptr || out_target_start == nullptr || out_path_len == nullptr ||
        out_query_len == nullptr || out_authority == nullptr || conn.recv_slice.empty() ||
        conn.recv_buf.data() != conn.recv_slice.data() || conn.recv_buf.len() == 0 ||
        conn.req_body_mode != BodyMode::None || conn.req_body_remaining != 0 ||
        conn.req_header_end == 0 || conn.recv_buf.len() != conn.req_header_end)
        return false;
    HttpParser parser;
    parser.reset();
    if (parser.parse(conn.recv_buf.data(), conn.recv_buf.len(), out_req) != ParseStatus::Complete ||
        parser.header_end != conn.req_header_end || out_req->method != HttpMethod::GET ||
        out_req->version != HttpVersion::Http11 || out_req->has_content_length ||
        out_req->chunked || out_req->upgrade || out_req->has_upgrade_header)
        return false;
    const i64 target_len = out_req->path.len.value();
    i64 target_start;
    if (!byte_span_offset_within(conn.recv_buf.data(),
                                 conn.recv_buf.len(),
                                 out_req->path.ptr,
                                 target_len,
                                 &target_start))
        return false;
    if (target_len == 0 || out_req->path.ptr[0] != '/') return false;

    decltype(out_req->header_count) host_count = 0;
    decltype(out_req->header_count) connection_count = 0;
    const Header* host = nullptr;
    for (decltype(out_req->header_count) i = 0; i < out_req->header_count; i++) {
        const Header& header = out_req->headers[i];
        if (redirect_name_eq(header.name, "host", 4)) {
            if (host_count != 0) return false;
            host_count = 1;
            host = &header;
        } else if (redirect_name_eq(header.name, "connection", 10)) {
            if (connection_count != 0 || !redirect_connection_close(header.value)) return false;
            connection_count = 1;
        } else if (redirect_name_eq(header.name, "content-length", 14) ||
                   redirect_name_eq(header.name, "transfer-encoding", 17) ||
                   redirect_name_eq(header.name, "te", 2) ||
                   redirect_name_eq(header.name, "expect", 6) ||
                   redirect_name_eq(header.name, "upgrade", 7)) {
            return false;
        }
    }
    if (host_count != 1 || connection_count != 1 || host == nullptr ||
        !redirect_authority_syntax_valid(host->value, out_authority) ||
        (require_listener_port_match &&
         !redirect_legacy_authority_matches_listener(*out_authority, conn.listener_context.port)))
        return false;

    i64 path_len = target_len;
    for (i64 i = 0; i < target_len; i++) {
        const u8 c = byte_value(out_req->path.ptr[i]);
        if (c == '?') {
            path_len = i;
            break;
        }
        if (c == '#' || c < 0x21 || c == 0x7f) return false;
    }
    for (i64 i = path_len; i < target_len; i++) {
        const u8 c = byte_value(out_req->path.ptr[i]);
        if (c == '#' || c < 0x21 || c == 0x7f) return false;
    }
    if (path_len == 0) return false;
    range_int<0, __int128_t{UINT32_MAX} + 1> bounded_target, bounded_path;
    if (!bounded_target.try_set(target_len) || !bounded_path.try_set(path_len)) return false;
    *out_target_start = target_start;
    *out_path_len = bounded_path.value();
    *out_query_len = (bounded_target - bounded_path).value();
    return true;
}

[[nodiscard]] inline bool build_redirect_response(const Connection& conn,
                                                  const RouteConfig& config,
                                                  u16 policy_id,
                                                  u8* out,
                                                  i64 out_cap,
                                                  i64* out_len) {
    if (out_len == nullptr) return false;
    *out_len = 0;
    if (out == nullptr || out_cap < 0 || conn.tls_active || !conn.listener_context.valid() ||
        conn.listener_context.transport != ListenerTransport::Cleartext ||
        !config.redirect_policy_id_is_valid(policy_id))
        return false;
    range_int<1, __int128_t{kMaxRedirectPolicies} + 1> checked_policy_id;
    if (!checked_policy_id.try_set(policy_id)) return false;
    const auto& policy =
        config.redirect_policies[(checked_policy_id - range_constant<1>()).index()];
    if (!redirect_policy_spec_valid(policy)) return false;
    const bool legacy_profile = policy.authority == RedirectPolicyAuthority::RequestHost;

    ParsedRequest req{};
    i64 target_start = 0, path_len = 0, query_len = 0;
    RedirectAuthorityView authority{};
    if (!redirect_origin_request_valid(
            conn, legacy_profile, &req, &target_start, &path_len, &query_len, &authority))
        return false;

    char status[3] = {
        last_decimal_digit(range_int{policy.status_code}.template divided_by<100>().to_u64()),
        last_decimal_digit(range_int{policy.status_code}.template divided_by<10>().to_u64()),
        last_decimal_digit(range_int{policy.status_code}.to_u64())};
    char date[32];
    char body_scratch[kFormatIntegerBufferSize];
    char port_scratch[kFormatIntegerBufferSize];
    const Str body_digits = format_integer(policy.body.len.value(), body_scratch);
    const Str port_digits = format_integer(conn.listener_context.port, port_scratch);
    const i64 date_len = strict_response_date(date, realtime_us());
    if (date_len == 0) return false;

    const Str location_authority = legacy_profile ? authority.value : policy.static_authority;
    const bool append_listener_port = legacy_profile && !authority.has_port;
    const i64 location_query_len = legacy_profile ? query_len : 0;
    static constexpr char kLocationPrefix[] = "\r\nLocation: http://";
    static constexpr char kLegacyTail[] = "\r\nConnection: close\r\n\r\n";
    static constexpr char kFixedLocationPrefix[] = "\r\nConnection: close\r\nLocation: http://";
    static constexpr char kFixedTail[] = "\r\n\r\n";
    constexpr i64 kCommonBytes =
        range_constant<
            sizeof("HTTP/1.1 000 \r\nServer: \r\nDate: \r\nContent-Type: \r\nContent-Length: ") -
            1>()
            .value();
    constexpr i64 kLegacyBytes = kCommonBytes +
                                 range_constant<sizeof(kLocationPrefix) - 1>().value() +
                                 range_constant<sizeof(kLegacyTail) - 1>().value();
    constexpr i64 kFixedBytes = kCommonBytes +
                                range_constant<sizeof(kFixedLocationPrefix) - 1>().value() +
                                range_constant<sizeof(kFixedTail) - 1>().value();
    range_int<0, __int128_t{kMaxRedirectReasonLen} + 1> reason_len;
    range_int<0, __int128_t{kMaxRedirectServerLen} + 1> server_len;
    range_int<0, __int128_t{kMaxRedirectContentTypeLen} + 1> content_type_len;
    range_int<0, __int128_t{kMaxRedirectTargetPathLen} + 1> target_path_len;
    range_int<0, __int128_t{kMaxRedirectBodyLen} + 1> body_bytes;
    range_int<0, 256> authority_len;
    range_int<0, __int128_t{UINT32_MAX} + 1> query_bytes;
    range_int<0, 30> date_bytes;
    range_int<0, __int128_t{kFormatIntegerBufferSize} + 1> body_digit_count;
    range_int<0, __int128_t{kFormatIntegerBufferSize} + 1> port_digit_count;
    if (!reason_len.try_set(policy.reason.len.value()) ||
        !server_len.try_set(policy.server.len.value()) ||
        !content_type_len.try_set(policy.content_type.len.value()) ||
        !target_path_len.try_set(policy.target_path.len.value()) ||
        !body_bytes.try_set(policy.body.len.value()) ||
        !authority_len.try_set(location_authority.len.value()) ||
        !query_bytes.try_set(location_query_len) || !date_bytes.try_set(date_len) ||
        !body_digit_count.try_set(body_digits.len.value()) ||
        !port_digit_count.try_set(append_listener_port ? port_digits.len.value() : 0))
        return false;
    range_int<0, kLegacyBytes + kFixedBytes + 1> fixed_bytes;
    range_int<0, 2> port_colon;
    if (!fixed_bytes.try_set(legacy_profile ? kLegacyBytes : kFixedBytes) ||
        !port_colon.try_set(append_listener_port ? 1 : 0))
        return false;
    auto required = fixed_bytes + reason_len + server_len + date_bytes + content_type_len +
                    body_digit_count + authority_len + port_colon + port_digit_count +
                    target_path_len + query_bytes + body_bytes;
    if (required.value() > out_cap) return false;

    decltype(required) pos{};
    auto put = [&](const void* data, auto count) {
        auto next = pos;
        if (!next.try_set((pos + count).value()) || next.value() > required.value() ||
            (count.value() != 0 && data == nullptr))
            return false;
        if (count.value() != 0) __builtin_memcpy(out + pos.index(), data, count.to_u64());
        pos = next;
        return true;
    };
    auto put_lit = [&]<size_t N>(const char (&value)[N]) {
        return put(value, range_constant<N - 1>());
    };
    range_int<0, __int128_t{UINT32_MAX} + 1> target_offset, path_offset;
    if (!target_offset.try_set(target_start) || !path_offset.try_set(path_len)) return false;
    if (!put_lit("HTTP/1.1 ") || !put(status, range_constant<3>()) || !put_lit(" ") ||
        !put(policy.reason.ptr, reason_len) || !put_lit("\r\nServer: ") ||
        !put(policy.server.ptr, server_len) || !put_lit("\r\nDate: ") || !put(date, date_bytes) ||
        !put_lit("\r\nContent-Type: ") || !put(policy.content_type.ptr, content_type_len) ||
        !put_lit("\r\nContent-Length: ") || !put(body_digits.ptr, body_digit_count) ||
        !(legacy_profile ? put_lit(kLocationPrefix) : put_lit(kFixedLocationPrefix)) ||
        !put(location_authority.ptr, authority_len) ||
        (append_listener_port && (!put_lit(":") || !put(port_digits.ptr, port_digit_count))) ||
        !put(policy.target_path.ptr, target_path_len) ||
        !put(conn.recv_buf.data() + (target_offset + path_offset).index(), query_bytes) ||
        !(legacy_profile ? put_lit(kLegacyTail) : put_lit(kFixedTail)) ||
        !put(policy.body.ptr, body_bytes))
        return false;
    *out_len = pos.value();
    return true;
}

inline bool stage_redirect_response(Connection& conn, const RouteConfig& config, u16 policy_id) {
    u8 scratch[SlicePool::kSliceSize];
    const i64 cap = conn.send_buf.capacity() < range_constant<sizeof(scratch)>().value()
                        ? conn.send_buf.capacity()
                        : range_constant<sizeof(scratch)>().value();
    i64 len = 0;
    if (!build_redirect_response(conn, config, policy_id, scratch, cap, &len)) return false;
    conn.send_buf.reset();
    return range_int{conn.send_buf.write(scratch, len)}.value() == len;
}

// Every Envoy inline *response* header, pinned v1.39.1, from two sources:
//
// 1. The unconditional macro-defined set: envoy/http/header_map.h
//    `INLINE_RESP_HEADERS` + `INLINE_REQ_RESP_HEADERS` + (Codex round-17
//    review of #698, correcting a gap in this inventory) `INLINE_RESP_
//    HEADERS_TRAILERS` (line 276: `INLINE_RESP_STRING_HEADERS_TRAILERS`,
//    line 272 -- `GrpcMessage` -- + `INLINE_RESP_NUMERIC_HEADERS_TRAILERS`,
//    line 274 -- `GrpcStatus`). Despite the "_TRAILERS" name this macro is
//    NOT trailer-only: `ResponseHeaderOrTrailerMap` (line 761) mixes it in
//    once, and both `ResponseHeaderMap` (line 771, `public
//    ResponseHeaderOrTrailerMap`) and `ResponseTrailerMap` (line 786,
//    `public ResponseHeaderOrTrailerMap`) inherit it -- so `grpc-status` and
//    `grpc-message` get an O(1) inline slot on an ordinary HTTP/1.1 response
//    *header* map, the exact map this profile builds from, not only on a
//    trailer map (which Rut does not model at all). All three macros are
//    registered unconditionally for every build
//    (source/common/http/header_map_impl.cc).
//
// 2. Headers a stock (all-extensions-linked) Envoy binary registers as custom
//    inline slots at static-init time via a file-scope
//    `Http::RegisterCustomInlineHeader<Type::ResponseHeaders>` member/global
//    (source/common/http/header_map.h `CustomInlineHeaderRegistry`): this
//    registration runs whenever the translation unit is linked in, independent
//    of whether the corresponding filter is configured in any listener.
//    Enumerated via `gh api search/code -f q='repo:envoyproxy/envoy
//    RegisterCustomInlineHeader'` (21 hits) and confirmed present at the
//    v1.39.1 tag for each hit below (a name is included only once even when
//    multiple filters register it):
//      - cache-control:    source/extensions/filters/http/cache/cache_custom_headers.cc:42,
//                          source/extensions/filters/http/cache_v2/cache_custom_headers.cc:42,
//                          source/extensions/filters/http/compressor/compressor_filter.cc:29-30,
//                          source/extensions/filters/http/decompressor/decompressor_filter.cc:18-19,
//                          source/extensions/stat_sinks/hystrix/hystrix.cc:29-30
//      - content-encoding: source/extensions/filters/http/compressor/compressor_filter.cc:37-38,
//                          source/extensions/filters/http/decompressor/decompressor_filter.cc:20-21
//      - last-modified:    source/extensions/filters/http/cache/cache_custom_headers.cc:43,
//                          source/extensions/filters/http/cache_v2/cache_custom_headers.cc:43
//      - etag:             source/extensions/filters/http/cache/cache_custom_headers.cc:44,
//                          source/extensions/filters/http/cache_v2/cache_custom_headers.cc:44,
//                          source/extensions/filters/http/compressor/compressor_filter.cc:31-32
//      - age:              source/extensions/filters/http/cache/cache_custom_headers.cc:45,
//                          source/extensions/filters/http/cache_v2/cache_custom_headers.cc:45
//      - expires:          source/extensions/filters/http/cache/cache_custom_headers.cc:46,
//                          source/extensions/filters/http/cache_v2/cache_custom_headers.cc:46
//      - vary:             source/extensions/filters/http/compressor/compressor_filter.cc:33-34
//      - access-control-allow-origin:
//        source/extensions/filters/http/cors/cors_filter.cc:31-32,
//        source/extensions/stat_sinks/hystrix/hystrix.cc:25-26
//      - access-control-allow-credentials:
//        source/extensions/filters/http/cors/cors_filter.cc:33-35
//      - access-control-allow-methods:
//        source/extensions/filters/http/cors/cors_filter.cc:36-37
//      - access-control-allow-headers:
//        source/extensions/filters/http/cors/cors_filter.cc:38-39,
//        source/extensions/stat_sinks/hystrix/hystrix.cc:27-28
//      - access-control-max-age:
//        source/extensions/filters/http/cors/cors_filter.cc:40-41
//      - access-control-expose-headers:
//        source/extensions/filters/http/cors/cors_filter.cc:42-43
//      - access-control-allow-private-network:
//        source/extensions/filters/http/cors/cors_filter.cc:47-49
//    Every other `RegisterCustomInlineHeader` hit in that search registers a
//    `Type::RequestHeaders` (or, for `test/...` files, is not part of a stock
//    build) and is therefore not response-relevant here: `accept`
//    (contrib/sxg, grpc_http1_reverse_bridge, grpc_web), `referer`
//    (access_loggers/grpc, access_loggers/open_telemetry, filters/common/expr),
//    `cdn-loop` (cdn_loop/filter.cc), `accept-encoding`/`content-encoding`-request
//    /`cache-control`-request (compressor/decompressor, request side only),
//    `origin`/`access-control-request-*` (cors, jwt_authn), `authorization`
//    (oauth2), `authentication` (skywalking). This inventory is a code-search
//    snapshot: it would miss a custom registration in a file deleted from the
//    default branch since v1.39.1 was cut, but every hit it did find was
//    verified to exist, unchanged in kind, at the pinned tag.
//
// Minus the four names carved out with their own special-cased handling in
// `build_upstream_order_response_headers` below:
//   - `content-length`: already rejected on duplicate by the
//     `content_length_count != 1` precondition at the top of that function
//     (a fixed, singular framing field, checked before this table is
//     consulted at all).
//   - `server`: Envoy's `server_header_transformation: OVERWRITE` replaces
//     the upstream value in place rather than rejecting a duplicate, so it is
//     deliberately deduplicated first-wins by the dedicated `is_server`
//     branch below instead of failing closed here.
//   - `connection`: not counted at all (Codex round-16 review of #698,
//     correcting a round-15-era gap): every occurrence is unconditionally
//     dropped by the same fixed hop-by-hop set the second loop below always
//     applies, so a duplicate can never reach the wire and must not fail the
//     response closed, exactly like the `keep-alive`/`upgrade`/
//     `proxy-connection` exemptions below. This table still excludes it
//     because it needs no per-name exemption logic at all -- unlike those
//     three, which stay in the table for other reasons (Envoy registers them
//     as inline slots) and need the duplicate check skipped explicitly,
//     `connection` was never in this table to begin with. The response's own
//     persistence decision (`resp.keep_alive` / `resp.connection_close`,
//     consulted by `on_upstream_response` for upstream pooling) is computed
//     once by the parser from every physical `Connection` field with `close`
//     sticky (`match_connection_response`, src/runtime/http_parser.cc), so it
//     is already correct regardless of how many occurrences there are or
//     what order they arrive in -- nothing here needs to re-derive it.
//   - `transfer-encoding`: any occurrence at all (not just a duplicate) is
//     already rejected in the loop below, matching Envoy's protocol-error
//     handling for a non-"chunked" coding -- strictly stronger than a
//     duplicate check, so adding it here would be redundant.
// `:status` (`INLINE_RESP_NUMERIC_HEADERS` -> `Status`) is also excluded: it
// is an HTTP/2 pseudo-header carried on the status line, never a literal
// HTTP/1.1 header field, so it can never appear in `resp.headers` here.
//
// `keep-alive`, `upgrade`, and `proxy-connection` stay in this table (Envoy
// does register them as inline slots), but the duplicate-count loop below
// exempts them: they are also in the fixed hop-by-hop set the second loop
// always drops regardless of `hide_headers`, so a duplicate of one of them
// can never reach the wire as two physical lines and must not fail the
// response closed (Codex round-15 review of #698). Every other entry here is
// exempted from the count only when `hide_headers` names it, for the same
// reason -- a hidden duplicate never reaches the wire either.
//
// `grpc-status` and `grpc-message` (Codex round-17 review of #698) get no
// special exemption: they are ordinary forwarded headers like `content-type`
// (not hop-by-hop, so `always_dropped` is false for them below), subject to
// the same `hide_headers`-only exemption as the rest of the table.
inline constexpr Str kEnvoyInlineResponseHeaders[] = {
    lit_str("content-type"),
    lit_str("date"),
    lit_str("keep-alive"),
    lit_str("location"),
    lit_str("proxy-connection"),
    lit_str("proxy-status"),
    lit_str("upgrade"),
    lit_str("via"),
    lit_str("x-envoy-attempt-count"),
    lit_str("x-envoy-decorator-operation"),
    lit_str("x-envoy-degraded"),
    lit_str("x-envoy-immediate-health-check-fail"),
    lit_str("x-envoy-ratelimited"),
    lit_str("x-envoy-upstream-canary"),
    lit_str("x-envoy-upstream-healthchecked-cluster"),
    lit_str("x-envoy-upstream-service-time"),
    lit_str("x-request-id"),
    lit_str("cache-control"),
    lit_str("content-encoding"),
    lit_str("last-modified"),
    lit_str("etag"),
    lit_str("age"),
    lit_str("expires"),
    lit_str("vary"),
    lit_str("access-control-allow-origin"),
    lit_str("access-control-allow-credentials"),
    lit_str("access-control-allow-methods"),
    lit_str("access-control-allow-headers"),
    lit_str("access-control-max-age"),
    lit_str("access-control-expose-headers"),
    lit_str("access-control-allow-private-network"),
    lit_str("grpc-status"),
    lit_str("grpc-message"),
};
inline constexpr u32 kEnvoyInlineResponseHeaderCount =
    sizeof(kEnvoyInlineResponseHeaders) / sizeof(kEnvoyInlineResponseHeaders[0]);

// Envoy H1 profile (`header_order == Upstream`): preserves the upstream
// header order, lowercases every forwarded name, keeps an upstream `date`
// header in place (or appends one when absent), replaces the first `server`
// value in place (a later duplicate is dropped entirely, matching the
// upstream-value rule), and appends `connection: close` only when the
// downstream connection is closing. Dispatched from
// `build_strict_response_headers` below; every other prebuilt-response
// purpose fails closed here too so the response-read-deadline and buffering
// profiles (which assume the fixed-order `Synthesized` layout) can never
// observe this serializer even if their own admission checks are bypassed.
inline bool build_upstream_order_response_headers(
    Connection& conn,
    const RouteConfig& config,
    const ParsedResponse& resp,
    Http1PrebuiltResponsePurpose purpose = Http1PrebuiltResponsePurpose::None,
    bool draining = false) {
    if (conn.response_policy_id == 0 || conn.response_policy_id > config.response_policy_count)
        return false;
    const auto& policy =
        config.response_policies[(range_int{conn.response_policy_id} - range_constant<1>())
                                     .max(range_constant<0>())
                                     .index()];
    if (purpose != Http1PrebuiltResponsePurpose::None || !admitted_response_policy_valid(policy) ||
        policy.header_order != ResponsePolicyHeaderOrder::Upstream ||
        resp.version != HttpVersion::Http11 || resp.status_code < 200 || resp.status_code > 599 ||
        resp.status_code == 204 || resp.status_code == 205 || resp.status_code == 304 ||
        resp.headers_truncated || resp.content_length_count != 1 || !resp.has_content_length ||
        resp.chunked)
        return false;
    // Unlike `build_strict_response_headers` below, this profile never emits
    // `resp.reason` (the canonical table below replaces it), so an upstream
    // status line with an empty reason phrase (`HTTP/1.1 200 \r\n`, which
    // `parse_response` accepts) is not a rejection here. The control-character
    // scan still runs — it is a no-op on a zero-length reason and still
    // catches a malformed nonempty one before the canonical replacement.
    for (i64 i = 0; i < resp.reason.len.value(); i++) {
        const u8 c = byte_value(resp.reason.ptr[i]);
        if ((c < 0x20 && c != '\t') || c == 0x7f) return false;
    }
    // See the comment on `kEnvoyInlineResponseHeaders` above: Envoy stores
    // every name in that table as a single-valued "inline" header slot and
    // coalesces a duplicate into the existing entry (comma-joined) rather than
    // emitting a second physical field. This profile forwards headers verbatim
    // in upstream order instead of rebuilding a HeaderMap, so it cannot
    // reproduce that join; a duplicate would otherwise reach the client as two
    // physical lines for a header Envoy always serializes as one. Fail closed
    // instead of guessing which occurrence wins.
    //
    // Codex round-15 review (PR #698): this must only fire for a name that
    // will actually reach the wire. Three entries of `kEnvoyInlineResponseHeaders`
    // (`keep-alive`, `upgrade`, `proxy-connection`) are also in the fixed
    // hop-by-hop set the second loop below always skips regardless of
    // `hide_headers` -- a duplicate of one of those can never produce two
    // physical lines, so it must not fail the response closed. The rest of
    // the table is forwarded unless named by `hide_headers`, in which case it
    // is dropped for the same reason. This mirrors the second loop's own
    // `is_server`/`is_content_length`-free skip predicate (none of the
    // remaining table entries is `server` or `content-length`, so neither
    // carve-out applies here).
    //
    // Codex round-16 review (PR #698): `connection` needs the exact same
    // treatment even though it is not in `kEnvoyInlineResponseHeaders` --
    // every occurrence is unconditionally dropped by the second loop's fixed
    // hop-by-hop set below, so a duplicate can never reach the wire either
    // and a dedicated `connection_count` fail-closed check here served no
    // purpose. Removed rather than folded into `always_dropped`: `connection`
    // was never counted through the table loop, so there is nothing to
    // exempt it from. The response's persistence decision does not depend on
    // this loop at all -- `resp.keep_alive`/`resp.connection_close` are
    // computed once by the parser across every physical `Connection` field
    // with `close` sticky (`match_connection_response`,
    // src/runtime/http_parser.cc), so `on_upstream_response`'s upstream
    // pooling decision already honors a `close` token regardless of how many
    // `Connection` fields carried it.
    checked_index_range<kMaxHeaders> headers;
    checked_index_range<kEnvoyInlineResponseHeaderCount> inline_headers;
    if (!decltype(headers)::try_make(resp.header_count, &headers) ||
        !decltype(inline_headers)::try_make(kEnvoyInlineResponseHeaderCount, &inline_headers))
        return false;
    bool seen_inline[kEnvoyInlineResponseHeaderCount] = {};
    for (const auto i : headers) {
        const Str name = i.at(resp.headers).name;
        for (const auto t : inline_headers) {
            const Str inline_name = t.at(kEnvoyInlineResponseHeaders);
            if (name.len.value() != inline_name.len.value() ||
                !http_header_name_eq_ci(
                    name.ptr, name.len.value(), inline_name.ptr, inline_name.len.value()))
                continue;
            const bool always_dropped = response_policy_name_eq(name, "keep-alive") ||
                                        response_policy_name_eq(name, "upgrade") ||
                                        response_policy_name_eq(name, "proxy-connection");
            if (!always_dropped && !response_policy_hides_header(policy, name)) {
                if (t.at(seen_inline)) return false;
                t.at(seen_inline) = true;
            }
        }
        // `resp.chunked` (rejected above) is only set when the Transfer-Encoding
        // token list contains "chunked"; a coding such as `gzip` or
        // `chunked, gzip` leaves it false while still carrying the field, which
        // would otherwise pass the has_content_length/!chunked preconditions
        // above and be forwarded as an ordinary fixed-length body with the
        // field silently dropped. Envoy rejects the message outright: any
        // Transfer-Encoding value that is not exactly "chunked" is a protocol
        // error (ConnectionImpl::onHeadersCompleteImpl,
        // source/common/http/http1/codec_impl.cc,
        // Http1ResponseCodeDetails::InvalidTransferEncoding, RFC 7230 §3.3.3).
        // Match that fail-closed behavior instead of merely filtering the
        // header.
        if (response_policy_name_eq(name, "transfer-encoding")) return false;
    }
    Str reason{};
    if (!canonical_status_reason(resp.status_code, &reason)) return false;
    conn.response_header_buf.reset();
    auto put = [&](const char* p, i64 n) {
        range_int<0> physical_length;
        if ((n != 0 && !p) || !physical_length.try_set(n)) return false;
        return range_int{conn.response_header_buf.write(reinterpret_cast<const u8*>(p),
                                                        physical_length.value())}
                   .value() == physical_length.value();
    };
    auto put_lit = [&](const char* p) {
        StrLength length;
        return length.try_set(__builtin_strlen(p)) && put(p, length.value());
    };
    char line[3] = {
        last_decimal_digit(range_int{resp.status_code}.template divided_by<100>().to_u64()),
        last_decimal_digit(range_int{resp.status_code}.template divided_by<10>().to_u64()),
        last_decimal_digit(range_int{resp.status_code}.to_u64())};
    if (!put_lit("HTTP/1.1 ") || !put(line, 3) || !put_lit(" ") ||
        !put(reason.ptr, reason.len.value()) || !put_lit("\r\n"))
        return false;
    bool seen_date = false;
    bool seen_server = false;
    for (const auto i : headers) {
        const Header& h = i.at(resp.headers);
        const Str name = h.name;
        // Content-Length is the sole framing field this profile admits (see
        // the precondition above: exactly one, and it must be present). It
        // must never disappear from the downstream response while the body
        // is still streamed byte for byte, so a `hide_headers` entry naming
        // it is not honored here — mirroring how the fixed-order
        // `Synthesized` profile always re-emits it independent of the hide
        // list (it is never routed through that profile's own hide check).
        const bool is_content_length = response_policy_name_eq(name, "content-length");
        // `server` is handled by the dedicated branch below regardless of
        // `hide_headers`: Envoy's `server_header_transformation: OVERWRITE`
        // replaces the upstream `Server` value in place rather than dropping
        // it and re-appending the configured value at the end, so a
        // `hide_headers` entry naming `server` must not route it through the
        // generic hide check here (mirrors the `content-length` carve-out
        // just above).
        const bool is_server = response_policy_name_eq(name, "server");
        // Codex round-19 review (PR #698): this fixed set must match exactly
        // what Envoy's `ConnectionManagerUtility::mutateResponseHeaders`
        // (source/common/http/conn_manager_utility.cc, v1.39.1) removes for a
        // non-upgrade response with `clear_hop_by_hop` set (always true on
        // this fixed listener shape): `removeConnection()`, `removeUpgrade()`,
        // `removeTransferEncoding()`, `removeKeepAlive()`, and
        // `removeProxyConnection()` -- five calls, no more. `te` and
        // `trailer` used to be in this list too, but Envoy never removes
        // either on the response path: `TE` (`Headers::get().TE`) is only in
        // `INLINE_REQ_STRING_HEADERS` (request-only) and `removeTE()` is
        // called solely from `mutateRequestHeaders`
        // (conn_manager_utility.cc:348); `Trailer` is not an inline header at
        // all and has no `remove*()` call anywhere in
        // source/common/http/conn_manager_utility.cc or the HTTP/1 codec's
        // response encoding path (source/common/http/http1/codec_impl.cc).
        // Both are ordinary headers a real Envoy forwards unchanged on a
        // fixed-length (`Content-Length`) response, so this profile must too.
        if (!is_server && (response_policy_name_eq(name, "connection") ||
                           response_policy_name_eq(name, "keep-alive") ||
                           response_policy_name_eq(name, "proxy-connection") ||
                           response_policy_name_eq(name, "upgrade") ||
                           response_policy_name_eq(name, "transfer-encoding") ||
                           (!is_content_length && response_policy_hides_header(policy, name))))
            continue;
        if (is_server) {
            if (seen_server) continue;
            seen_server = true;
            if (!put_lit("server: ") || !put(policy.server.ptr, policy.server.len.value()) ||
                !put_lit("\r\n"))
                return false;
            continue;
        }
        if (response_policy_name_eq(name, "date")) seen_date = true;
        // Trim both leading and trailing optional whitespace (RFC 7230
        // §3.2.4 OWS), matching how the response parser exposes `h.value`
        // and how the Envoy-compatible request serializer trims both ends
        // (`callbacks_impl.h:5707-5710` above). Trimming only the leading
        // OWS here would forward the upstream's raw trailing whitespace
        // byte for byte, a wire mismatch Envoy's header-map serialization
        // does not reproduce.
        if (h.raw_value.len.value() != 0 && h.raw_value.ptr == nullptr) return false;
        const auto value = detail::trim_response_ows(h.raw_value, true);
        for (i64 c = 0; c < name.len.value(); c++) {
            char lower = name.ptr[c];
            range_int<'A', 'Z' + 1> upper;
            if (upper.try_set(range_int{lower}.value()))
                lower = (upper + range_constant<'a' - 'A'>()).to<char>();
            if (!put(&lower, 1)) return false;
        }
        if (!put_lit(": ") || !put(value.ptr, value.len.value()) || !put_lit("\r\n")) return false;
    }
    if (!seen_date) {
        char date[32];
        const u32 date_len = strict_response_date(date, realtime_us());
        if (date_len == 0 || !put_lit("date: ") || !put(date, date_len) || !put_lit("\r\n"))
            return false;
    }
    if (!seen_server && (!put_lit("server: ") ||
                         !put(policy.server.ptr, policy.server.len.value()) || !put_lit("\r\n")))
        return false;
    const bool policy_keep_alive =
        policy.connection == ResponsePolicyConnection::KeepAlive ||
        (policy.connection == ResponsePolicyConnection::Request && conn.req_client_keep_alive);
    // Preserve the server lifecycle gate set at the request boundary, exactly
    // as the Synthesized serializer does above. `draining` folds in the
    // shard's graceful-drain state, matching `build_h1_forward_response_headers`
    // above (`(draining || nominated_framing)`, `callbacks_impl.h:3182`): a
    // drain that begins after this request was admitted but before the
    // upstream response arrived must still advertise `connection: close` here,
    // because `on_response_sent` closes the client connection once
    // `loop->is_draining()` regardless of what this header block promised --
    // without this, a keep-alive response would let an HTTP/1.1 client
    // pipeline or reuse the connection for a request that can never be
    // served.
    const bool effective_keep_alive = conn.keep_alive && policy_keep_alive && !draining;
    conn.keep_alive = effective_keep_alive;
    if (!effective_keep_alive && !put_lit("connection: close\r\n")) return false;
    return put_lit("\r\n");
}

inline bool build_strict_response_headers(
    Connection& conn,
    const RouteConfig& config,
    const ParsedResponse& resp,
    Http1PrebuiltResponsePurpose purpose = Http1PrebuiltResponsePurpose::None,
    bool draining = false) {
    if (conn.response_policy_id == 0 || conn.response_policy_id > config.response_policy_count)
        return false;
    const auto& policy =
        config.response_policies[range_int{conn.response_policy_id}.template to<i64>() - 1];
    if (policy.header_order == ResponsePolicyHeaderOrder::Upstream)
        return build_upstream_order_response_headers(conn, config, resp, purpose, draining);
    const bool strict_no_body_metadata =
        purpose == Http1PrebuiltResponsePurpose::StrictNoBodyMetadataSuccess;
    if ((purpose != Http1PrebuiltResponsePurpose::None && !strict_no_body_metadata) ||
        !admitted_response_policy_valid(policy) || resp.version != HttpVersion::Http11 ||
        resp.status_code < 200 || resp.status_code > 599 || resp.status_code == 204 ||
        resp.status_code == 205 ||
        (strict_no_body_metadata ? resp.status_code != 304 || resp.content_length == 0
                                 : resp.status_code == 304) ||
        resp.headers_truncated || resp.content_length < 0 || resp.content_length_count != 1 ||
        !resp.has_content_length || resp.chunked || resp.reason.len.value() == 0)
        return false;
    for (i64 i = 0; i < resp.reason.len.value(); i++) {
        const u8 c = byte_value(resp.reason.ptr[i]);
        if ((c < 0x20 && c != '\t') || c == 0x7f) return false;
    }
    checked_index_range<kMaxHeaders> headers;
    if (!decltype(headers)::try_make(resp.header_count, &headers)) return false;
    decltype(resp.header_count) connection_count = 0;
    decltype(resp.header_count) content_type_count = 0;
    Str content_type{};
    for (const auto i : headers) {
        const Header& header = i.at(resp.headers);
        const Str name = header.name;
        if (response_policy_name_eq(name, "connection")) {
            // The policy always synthesizes the sole downstream Connection
            // field. Consume at most one upstream field; duplicate hop-by-hop
            // metadata is ambiguous and remains fail-closed.
            if (connection_count != 0) return false;
            connection_count = 1;
        } else if (response_policy_name_eq(name, "content-type")) {
            // Validate the complete typed-field inventory before applying the
            // hide policy so malformed or duplicate metadata never disappears.
            if (content_type_count != 0 || !response_policy_safe_content_type(header.value))
                return false;
            content_type_count = 1;
            content_type = header.value;
        } else if (strict_response_forbidden(name)) {
            return false;
        }
    }
    conn.response_header_buf.reset();
    auto put = [&](const char* p, i64 n) {
        range_int<0> physical_length;
        if ((n != 0 && !p) || !physical_length.try_set(n)) return false;
        return range_int{conn.response_header_buf.write(reinterpret_cast<const u8*>(p),
                                                        physical_length.value())}
                   .value() == physical_length.value();
    };
    auto put_lit = [&](const char* p) {
        StrLength length;
        return length.try_set(__builtin_strlen(p)) && put(p, length.value());
    };
    char num[kFormatIntegerBufferSize];
    char line[32];
    line[0] = last_decimal_digit(range_int{resp.status_code}.template divided_by<100>().to_u64());
    line[1] = last_decimal_digit(range_int{resp.status_code}.template divided_by<10>().to_u64());
    line[2] = last_decimal_digit(range_int{resp.status_code}.to_u64());
    if (!put_lit("HTTP/1.1 ") || !put(line, 3) || !put_lit(" ") ||
        !put(resp.reason.ptr, resp.reason.len.value()) || !put_lit("\r\nServer: ") ||
        !put(policy.server.ptr, policy.server.len.value()) || !put_lit("\r\nDate: "))
        return false;
    char date[32];
    const u32 date_len = strict_response_date(date, realtime_us());
    static constexpr Str kContentTypeName{"Content-Type", 12};
    const bool emit_content_type =
        content_type_count == 1 && !response_policy_hides_header(policy, kContentTypeName);
    if (date_len == 0 || !put(date, date_len) ||
        (emit_content_type &&
         (!put_lit("\r\nContent-Type: ") || !put(content_type.ptr, content_type.len.value()))) ||
        !put_lit("\r\nContent-Length: "))
        return false;
    const Str content_length = format_integer(resp.content_length, num);
    range_int<1, __int128_t{kFormatIntegerBufferSize} + 1> content_length_size;
    if (!content_length_size.try_set(content_length.len.value()) ||
        !put(content_length.ptr, content_length_size.to<u32>()) || !put_lit("\r\nConnection: "))
        return false;
    const bool policy_keep_alive =
        policy.connection == ResponsePolicyConnection::KeepAlive ||
        (policy.connection == ResponsePolicyConnection::Request && conn.req_client_keep_alive);
    // Preserve the server lifecycle gate set at the request boundary: a
    // draining connection must not be reopened by a response policy intent.
    const bool effective_keep_alive = conn.keep_alive && policy_keep_alive;
    conn.keep_alive = effective_keep_alive;
    if (!put_lit(effective_keep_alive ? "keep-alive\r\n" : "close\r\n")) return false;
    for (const auto i : headers) {
        const Header& h = i.at(resp.headers);
        if (response_policy_name_eq(h.name, "connection") ||
            response_policy_name_eq(h.name, "date") || response_policy_name_eq(h.name, "server") ||
            response_policy_name_eq(h.name, "content-length") ||
            response_policy_name_eq(h.name, "content-type") ||
            response_policy_hides_header(policy, h.name))
            continue;
        if (!put(h.name.ptr, h.name.len.value()) || !put_lit(": ")) return false;
        if (h.raw_value.len.value() != 0 && h.raw_value.ptr == nullptr) return false;
        const auto value = detail::trim_response_ows(h.raw_value, false);
        if (!put(value.ptr, value.len.value()) || !put_lit("\r\n")) return false;
    }
    return put_lit("\r\n");
}

template <typename Loop>
inline bool abandon_strict_upstream(Loop* loop, Connection& conn) {
    // Publish abandonment before closing the fd so late CQEs cannot dispatch
    // into the old upstream callback. Detach every callback/epoll state before
    // the downstream response is sent, and release the slot exactly once.
    conn.upstream_abandoned = true;
    conn.upstream_keep_alive = false;
    conn.set_slots(nullptr, nullptr, nullptr, nullptr);
    if constexpr (requires { loop->begin_strict_upstream_retirement(conn); }) {
        // io_uring's strict path must establish its recv-only drain ownership
        // before close clears the old armed state. Failure means the bounded C1
        // preconditions were not proven: close the entire request rather than
        // publish a response over an unsafe retirement.
        if (!loop->begin_strict_upstream_retirement(conn)) {
            loop->close_conn(conn);
            return false;
        }
    }
    if constexpr (requires { loop->discard_upstream_send(conn); }) {
        loop->discard_upstream_send(conn);
    }
    detach_upstream_close(loop, conn);
    release_upstream_slot(loop, conn);
    return true;
}

template <typename Loop>
inline bool prepare_clean_strict_upstream_retirement(Loop* loop, Connection& conn) {
    if (conn.response_policy_id == 0) return true;
    conn.upstream_keep_alive = false;
    if constexpr (requires { loop->prepare_clean_strict_upstream_retirement(conn); }) {
        // Both strict-success completion callbacks have detached their old
        // callback slots before reaching this point.  Establish exact recv
        // retirement before release_upstream_conn closes and clears the live
        // fd; if ownership is not provable, do not admit another downstream
        // request boundary over ambiguous kernel work.
        if (!loop->prepare_clean_strict_upstream_retirement(conn)) {
            loop->close_conn(conn);
            return false;
        }
    }
    return true;
}

enum class StrictResponseRejectionCause : u8 {
    Default = 0,
    UpstreamParse,
};

enum class ConfiguredForwardFailureDomain : u8 {
    ValidStatusLineHeaderFailure,
    CompleteUnsupportedResponse,
};

// A parser Error is not by itself evidence of an HTTP response.  This small
// independent witness deliberately accepts only a complete HTTP/1.0 or
// HTTP/1.1 status line with a numeric 100..599 status; it therefore leaves
// HTTP/0.9, invalid-version/status, and incomplete status-line inputs
// fail-closed (#266).
inline bool configured_forward_failure_status_line_witness(const u8* data,
                                                           u32 len,
                                                           u16* status_out) {
    if (data == nullptr || len < 12u || __builtin_memcmp(data, "HTTP/1.", 7) != 0 ||
        (data[7] != '0' && data[7] != '1') || data[8] != ' ' || len < 12u)
        return false;
    const u8 d0 = data[9], d1 = data[10], d2 = data[11];
    if (d0 < '0' || d0 > '9' || d1 < '0' || d1 > '9' || d2 < '0' || d2 > '9') return false;
    range_int<0, 10> hundreds, tens, ones;
    if (!hundreds.try_set(range_int{d0}.template to<i64>() - '0') ||
        !tens.try_set(range_int{d1}.template to<i64>() - '0') ||
        !ones.try_set(range_int{d2}.template to<i64>() - '0'))
        return false;
    const u16 status = (hundreds.template scaled_by<100>() + tens.template scaled_by<10>() + ones)
                           .template to<u16>();
    if (status < 100u || status > 599u) return false;
    const i64 limit = range_int{len}.value();
    constexpr auto kStatusEnd = range_constant<12>();
    if (kStatusEnd >= limit ||
        (data[kStatusEnd.index()] != ' ' && data[kStatusEnd.index()] != '\r'))
        return false;
    Http1BufferExtent cr = kStatusEnd;
    while (cr < limit) {
        range_int<0, UINT32_MAX> cr_slot;
        if (!cr_slot.try_set(cr.value())) return false;
        if (data[cr_slot.index()] == '\r') break;
        cr = cr_slot + range_constant<1>();
    }
    const auto lf = cr + range_constant<1>();
    range_int<0, UINT32_MAX> lf_slot;
    if (lf >= limit || !lf_slot.try_set(lf.value()) || data[lf_slot.index()] != '\n') return false;
    if (status_out != nullptr) *status_out = status;
    return true;
}

inline bool fixed_upload_head_configured_failure_response_is_stable(const Connection& conn,
                                                                    const RouteConfig& config,
                                                                    const u8* response,
                                                                    u32 response_len) {
    return fixed_upload_head_preconnect_failure_response_is_stable(
        conn,
        config,
        response,
        response_len,
        ResponseReadDeadlineProfile::None,
        /*require_normalized_date=*/true);
}

template <typename Loop>
inline bool try_prebuilt_fixed_upload_head_configured_failure(
    Loop* loop,
    Connection& conn,
    const IoEvent& ev,
    ConfiguredForwardFailureDomain domain,
    ResponseReadDeadlineProfile profile,
    ForwardResponseBufferingMode buffering,
    u8 method,
    u8 route_method,
    u32 generation,
    u16 bundle_id,
    const ResponseReadDeadlineUploadProof& upload,
    bool first_batch,
    bool progress_batch) {
    if constexpr (!requires(Loop* candidate, Connection& c) {
                      candidate->begin_prebuilt_http1_response(
                          c, u8{}, Http1RequestBufferDisposition::ExistingPipeline, u32{});
                  }) {
        return false;
    } else {
        const RouteConfig* config = conn.request_config.config_ptr();
        u16 witnessed_status = 0;
        const bool live_event = conn.upstream_recv_armed && ev.more && ev.result > 0;
        bool terminal_event = false;
        if constexpr (requires(Loop* candidate, const Connection& c, const IoEvent& event) {
                          candidate->current_terminal_response_recv_is_exact(
                              c, event, u32{}, ResponseReadDeadlineProfile::None, u8{}, u32{});
                      }) {
            terminal_event = loop != nullptr &&
                             loop->current_terminal_response_recv_is_exact(
                                 conn, ev, generation, profile, method, upload.upload_episode);
        }
        Http1BufferExtent copy_begin, copy_end;
        const bool valid_status = configured_forward_failure_status_line_witness(
            conn.upstream_recv_buf.data(), conn.upstream_recv_buf.len(), &witnessed_status);
        if (loop == nullptr || config == nullptr ||
            profile != ResponseReadDeadlineProfile::FixedContentLengthUploadHeaderOnlyHead ||
            buffering != ForwardResponseBufferingMode::None ||
            method != std::to_underlying(LogHttpMethod::Head) ||
            route_method == kRouteMethodInvalid || generation == 0 || bundle_id == 0 ||
            !config->policy_bundle_id_is_valid(bundle_id) || ev.type != IoEventType::UpstreamRecv ||
            ev.conn_id != conn.id || ev.aux != 0 || ev.result == -ENOBUFS ||
            ev.result == -ECANCELED || ev.upstream_episode != upload.upload_episode ||
            ev.copy_witness != IoEventCopyWitness::Full ||
            ev.copy_deadline_generation != generation ||
            ev.copy_deadline_profile != std::to_underlying(profile) ||
            ev.copy_deadline_method != method || !copy_begin.try_set(ev.copy_begin) ||
            !copy_end.try_set(ev.copy_end) || copy_end < copy_begin.value() ||
            copy_end - copy_begin != ev.result || copy_end != conn.upstream_recv_buf.len() ||
            (!terminal_event &&
             copy_begin != (progress_batch ? conn.response_read_deadline_progress_bytes : 0u)) ||
            !valid_status ||
            (domain == ConfiguredForwardFailureDomain::CompleteUnsupportedResponse &&
             conn.upstream_recv_buf.len() == 0) ||
            (!live_event && !terminal_event) || witnessed_status == 0) {
            return false;
        }

        // Bytes beyond any single declared Content-Length are not an
        // unsupported response; the terminal copy boundary is corrupt for this
        // early-retirement profile and must remain zero-byte fail-closed.
        if (terminal_event &&
            domain == ConfiguredForwardFailureDomain::CompleteUnsupportedResponse) {
            HttpResponseParser terminal_parser;
            ParsedResponse terminal_response;
            terminal_parser.reset();
            terminal_response.reset();
            if (terminal_parser.parse(conn.upstream_recv_buf.data(),
                                      conn.upstream_recv_buf.len(),
                                      &terminal_response) == ParseStatus::Complete &&
                terminal_response.content_length_count == 1 &&
                terminal_response.has_content_length && !terminal_response.chunked &&
                terminal_parser.header_end <= conn.upstream_recv_buf.len() &&
                range_int{conn.upstream_recv_buf.len()}.template to<i64>() -
                        range_int{terminal_parser.header_end}.template to<i64>() >
                    terminal_response.content_length)
                return false;
        }

        const bool deadline_owner =
            (first_batch && conn.response_read_deadline_first_batch &&
             conn.response_read_deadline_first_batch_generation == generation &&
             conn.response_read_deadline_first_batch_bundle_id == bundle_id &&
             conn.response_read_deadline_first_batch_profile == profile &&
             conn.response_read_deadline_first_batch_buffering == buffering &&
             response_read_deadline_upload_proof_equal(
                 conn.response_read_deadline_first_batch_upload, upload)) ||
            (progress_batch && !first_batch &&
             conn.response_read_deadline_state == ResponseReadDeadlineState::BatchPending &&
             conn.response_read_deadline_generation == generation &&
             conn.response_read_deadline_bundle_id == bundle_id &&
             conn.response_read_deadline_profile == profile &&
             conn.response_read_deadline_buffering == buffering &&
             ((conn.response_read_deadline_progress_generation == 0 &&
               conn.response_read_deadline_progress_episode == 0 &&
               conn.response_read_deadline_progress_bytes == 0 &&
               (ev.copy_begin == 0 || terminal_event)) ||
              (conn.response_read_deadline_progress_generation == generation &&
               conn.response_read_deadline_progress_episode == upload.upload_episode &&
               conn.response_read_deadline_progress_bytes != 0)) &&
             response_read_deadline_upload_proof_equal(conn.response_read_deadline_upload,
                                                       upload)) ||
            (!first_batch && !progress_batch &&
             (conn.response_read_deadline_state == ResponseReadDeadlineState::Armed ||
              conn.response_read_deadline_state == ResponseReadDeadlineState::ExpiryPending) &&
             conn.response_read_deadline_generation == generation &&
             conn.response_read_deadline_bundle_id == bundle_id &&
             conn.response_read_deadline_profile == profile &&
             conn.response_read_deadline_buffering == buffering &&
             conn.response_read_deadline_progress_generation == 0 &&
             conn.response_read_deadline_progress_episode == 0 &&
             conn.response_read_deadline_progress_bytes == 0 &&
             response_read_deadline_upload_proof_equal(conn.response_read_deadline_upload, upload));
        const bool transport_owner =
            fixed_upload_head_success_proof_is_stable(conn,
                                                      upload,
                                                      config,
                                                      bundle_id,
                                                      profile,
                                                      buffering,
                                                      method,
                                                      route_method,
                                                      /*allow_retired_episode=*/false,
                                                      terminal_event);
        if (!deadline_owner || upload.upload_episode == 0 || method != conn.req_method ||
            !response_read_deadline_route_method_matches(method, route_method) ||
            !transport_owner) {
            return false;
        }

        const auto& bundle = config->policy_bundles[range_int{bundle_id}.template to<i64>() - 1];
        if (bundle.response_buffering != buffering ||
            bundle.response_policy_id != conn.response_policy_id ||
            bundle.failure_policy_id != conn.failure_policy_id ||
            bundle.timeout_failure_policy_id != conn.timeout_failure_policy_id ||
            !config->failure_policy_id_is_valid(conn.failure_policy_id)) {
            return false;
        }
        const auto& failure =
            config->failure_policies[range_int{conn.failure_policy_id}.template to<i64>() - 1];
        if (failure.version != ForwardFailurePolicyVersion::Http11 ||
            failure.status_code != kStatusBadGateway ||
            failure.connection != ForwardFailurePolicyConnection::Request ||
            failure.head_mode != FailurePolicyHeadMode::SuppressBody) {
            return false;
        }

        u8 scratch[SlicePool::kSliceSize];
        u32 response_len = 0;
        if (!build_failure_policy_response(conn,
                                           *config,
                                           /*suppress_body=*/true,
                                           scratch,
                                           sizeof(scratch),
                                           &response_len) ||
            response_len == 0 ||
            range_int{response_len}.value() > conn.response_header_buf.capacity() ||
            !fixed_upload_head_configured_failure_response_is_stable(
                conn, *config, scratch, response_len)) {
            return false;
        }

        conn.http1_prebuilt_response_layout = Http1PrebuiltResponseLayout::HeaderOnlyHead;
        conn.http1_prebuilt_response_purpose =
            Http1PrebuiltResponsePurpose::ConfiguredForwardFailure;
        conn.http1_prebuilt_deadline_profile = profile;
        conn.http1_prebuilt_deadline_method = method;
        conn.http1_prebuilt_deadline_route_method = route_method;
        conn.http1_prebuilt_deadline_generation = generation;
        conn.http1_prebuilt_deadline_bundle_id = bundle_id;
        conn.http1_prebuilt_deadline_config.set_borrowed(config);
        conn.http1_prebuilt_deadline_upload = upload;
        conn.http1_prebuilt_header_end = response_len;
        conn.http1_prebuilt_total_len = response_len;
        conn.http1_prebuilt_body_len = 0;
        conn.http1_prebuilt_status = failure.status_code;
        conn.resp_status = failure.status_code;
        conn.resp_body_mode = BodyMode::None;
        conn.resp_body_remaining = 0;
        conn.resp_body_sent = 0;
        conn.upstream_send_len = 0;
        conn.response_header_buf.reset();
        if (conn.response_header_buf.write(scratch, response_len) != response_len) {
            loop->close_conn(conn);
            return true;
        }

        if constexpr (requires(Loop* candidate, Connection& c) {
                          candidate->disarm_response_read_deadline(c);
                      }) {
            loop->disarm_response_read_deadline(conn);
        } else {
            return false;
        }
        const u8 selected_targets = terminal_event ? u8{} : kUpstreamOpRecv;
        if (!loop->begin_prebuilt_http1_response(conn,
                                                 selected_targets,
                                                 Http1RequestBufferDisposition::ExistingPipeline,
                                                 conn.retry_req_send_len,
                                                 terminal_event ? &ev : nullptr)) {
            if (conn.fd >= 0) loop->close_conn(conn);
            return true;
        }
        conn.upstream_recv_buf.reset();
        return true;
    }
}

template <typename Loop>
inline bool try_prebuilt_strict_parse_failure(Loop* loop, Connection& conn) {
    if constexpr (!requires(Loop* candidate, Connection& c) {
                      candidate->begin_prebuilt_http1_response(
                          c, u8{}, Http1RequestBufferDisposition::ExistingPipeline, u32{});
                  }) {
        return false;
    } else {
        // This is deliberately narrower than the general strict rejection
        // path.  Only the paired, reusable, bodyless HEAD contract may publish
        // its configured 502 while an old recv episode drains through D2.
        // Every check before scratch serialization is mutation-free.
        if (conn.upstream_recv_buf.len() == 0 || conn.request_config.config_ptr() == nullptr ||
            conn.response_policy_id == 0 || conn.failure_policy_id == 0 ||
            !conn.request_config.config_ptr()->response_policy_id_is_valid(
                conn.response_policy_id) ||
            !conn.request_config.config_ptr()->failure_policy_id_is_valid(conn.failure_policy_id) ||
            !conn.response_policy_suppress_body || !conn.failure_policy_suppress_body ||
            conn.protocol != ConnProtocol::Http11 || conn.tls_active ||
            conn.req_http_version != std::to_underlying(HttpVersion::Http11) ||
            conn.req_method != std::to_underlying(LogHttpMethod::Head) || !conn.keep_alive ||
            !conn.req_client_keep_alive || conn.req_client_connection_close ||
            conn.req_client_connection_close_exact ||
            !request_connection_restates_default_persistence(conn) ||
            conn.req_client_has_content_length || conn.req_client_has_transfer_encoding ||
            conn.req_client_has_te || conn.req_client_has_expect ||
            conn.req_client_has_upgrade_header || conn.req_malformed || conn.req_wants_upgrade ||
            conn.req_header_override_count != 0 || conn.req_header_override_overflow ||
            conn.resp_header_mutation_count != 0 || conn.resp_header_mutation_pending_count != 0 ||
            conn.resp_header_mutation_pending_overflow || conn.resp_header_mutation_overflow ||
            conn.req_body_mode != BodyMode::None || conn.req_body_remaining != 0 ||
            conn.req_body_streamed || conn.state != ConnState::Proxying || conn.req_start_us == 0 ||
            conn.proxy_resp_started || conn.resp_body_sent != 0 || conn.send_progress != 0 ||
            conn.send_armed || conn.on_send != nullptr || !conn.request_upload_complete ||
            conn.upstream_request_incomplete || conn.upstream_connect_armed ||
            conn.upstream_send_armed || conn.response_header_buf.is_released() ||
            !conn.response_header_buf.valid())
            return false;

        const auto& response =
            conn.request_config.config_ptr()
                ->response_policies[range_int{conn.response_policy_id}.template to<i64>() - 1];
        const auto& failure =
            conn.request_config.config_ptr()
                ->failure_policies[range_int{conn.failure_policy_id}.template to<i64>() - 1];
        if (response.version != ResponsePolicyVersion::Http11 ||
            response.framing != ResponsePolicyFraming::ContentLength ||
            response.connection != ResponsePolicyConnection::Request ||
            response.head_mode != ResponsePolicyHeadMode::SuppressBody ||
            failure.version != ForwardFailurePolicyVersion::Http11 ||
            failure.status_code != kStatusBadGateway ||
            failure.connection != ForwardFailurePolicyConnection::Request ||
            failure.head_mode != FailurePolicyHeadMode::SuppressBody)
            return false;

        u8 scratch[SlicePool::kSliceSize];
        u32 header_len = 0;
        if (!build_failure_policy_response(conn,
                                           *conn.request_config.config_ptr(),
                                           /*suppress_body=*/true,
                                           scratch,
                                           sizeof(scratch),
                                           &header_len) ||
            header_len == 0 || range_int{header_len}.value() > conn.response_header_buf.capacity())
            return false;

        // Serialization and capacity are now proven.  Publish the exact
        // header-only failure state before transferring ownership to D2.
        conn.response_header_buf.reset();
        if (conn.response_header_buf.write(scratch, header_len) != header_len) {
            loop->close_conn(conn);
            return true;
        }
        conn.resp_status = kStatusBadGateway;
        conn.resp_body_mode = BodyMode::None;
        conn.resp_body_remaining = 0;
        conn.resp_body_sent = 0;
        conn.upstream_send_len = 0;

        const u8 selected_targets = conn.upstream_recv_armed ? kUpstreamOpRecv : u8{};
        if (!loop->begin_prebuilt_http1_response(conn,
                                                 selected_targets,
                                                 Http1RequestBufferDisposition::ExistingPipeline,
                                                 conn.retry_req_send_len)) {
            // D2 may already have closed on an episode-exhaustion or submit
            // failure.  Do not run close bookkeeping twice.
            if (conn.fd >= 0) loop->close_conn(conn);
            return true;
        }
        // Invalid origin bytes are no longer authoritative after D2 owns the
        // complete downstream header and the old upstream episode.
        conn.upstream_recv_buf.reset();
        return true;
    }
}

template <typename Loop>
inline void reject_strict_response(
    Loop* loop,
    Connection& conn,
    StrictResponseRejectionCause cause = StrictResponseRejectionCause::Default) {
    // Only a non-empty parser error has the bounded D2 admission below. Every
    // other reusable paired HEAD rejection still closes before detaching,
    // clearing callbacks, or staging downstream bytes.
    if (conn.failure_policy_suppress_body) {
        if (cause == StrictResponseRejectionCause::UpstreamParse &&
            try_prebuilt_strict_parse_failure(loop, conn))
            return;
        loop->close_conn(conn);
        return;
    }
    if (!abandon_strict_upstream(loop, conn)) return;
    static const char k502[] =
        "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 11\r\n"
        "Connection: close\r\n\r\nBad Gateway";
    conn.send_buf.reset();
    conn.send_buf.append_up_to_capacity(reinterpret_cast<const u8*>(k502), sizeof(k502) - 1);
    conn.keep_alive = false;
    conn.resp_status = kStatusBadGateway;
    conn.upstream_keep_alive = false;
    conn.transition_to_sending(&on_response_sent<Loop>);
    send_terminal_response(loop, conn);
}

template <typename Loop>
void on_upstream_response(void* lp, Connection& conn, IoEvent ev) {
    auto* loop = static_cast<Loop*>(lp);
    const bool explicit_first_batch = conn.response_read_deadline_first_batch;
    const bool explicit_progress_batch =
        conn.response_read_deadline_state == ResponseReadDeadlineState::BatchPending;
    const ResponseReadDeadlineProfile explicit_profile =
        explicit_progress_batch ? conn.response_read_deadline_profile
                                : conn.response_read_deadline_first_batch_profile;
    const u32 explicit_generation = explicit_progress_batch
                                        ? conn.response_read_deadline_generation
                                        : conn.response_read_deadline_first_batch_generation;
    const u16 explicit_bundle_id = explicit_progress_batch
                                       ? conn.response_read_deadline_bundle_id
                                       : conn.response_read_deadline_first_batch_bundle_id;
    const ForwardResponseBufferingMode explicit_buffering =
        explicit_progress_batch ? conn.response_read_deadline_buffering
                                : conn.response_read_deadline_first_batch_buffering;
    const u8 explicit_method = explicit_progress_batch
                                   ? conn.response_read_deadline_method
                                   : conn.response_read_deadline_first_batch_method;
    const u8 explicit_route_method = explicit_progress_batch
                                         ? conn.response_read_deadline_route_method
                                         : conn.response_read_deadline_first_batch_route_method;
    const ResponseReadDeadlineUploadProof explicit_upload =
        explicit_progress_batch ? conn.response_read_deadline_upload
                                : conn.response_read_deadline_first_batch_upload;
    auto disarm_explicit_deadline = [&]() {
        if constexpr (requires(Loop* candidate, Connection& c) {
                          candidate->disarm_response_read_deadline(c);
                      }) {
            loop->disarm_response_read_deadline(conn);
        } else {
            conn.clear_response_read_deadline();
            conn.response_read_deadline_first_batch = false;
        }
    };
    auto try_configured_head_failure = [&](ConfiguredForwardFailureDomain domain) {
        if (!(explicit_first_batch || explicit_progress_batch) ||
            explicit_profile != ResponseReadDeadlineProfile::FixedContentLengthUploadHeaderOnlyHead)
            return false;
        return try_prebuilt_fixed_upload_head_configured_failure(loop,
                                                                 conn,
                                                                 ev,
                                                                 domain,
                                                                 explicit_profile,
                                                                 explicit_buffering,
                                                                 explicit_method,
                                                                 explicit_route_method,
                                                                 explicit_generation,
                                                                 explicit_bundle_id,
                                                                 explicit_upload,
                                                                 explicit_first_batch,
                                                                 explicit_progress_batch);
    };
    auto record_reused_response_health = [&]() {
        if (!conn.upstream_reused) return;
        record_passive_connect_result(loop, conn.request_config.config_ptr(), conn, 0);
        conn.upstream_reused = false;
    };
    const bool configured_head_candidate =
        (explicit_first_batch || explicit_progress_batch) &&
        explicit_profile == ResponseReadDeadlineProfile::FixedContentLengthUploadHeaderOnlyHead;
    bool exact_terminal_response_recv = false;
    if constexpr (requires(Loop* candidate, const Connection& c, const IoEvent& event) {
                      candidate->current_terminal_response_recv_is_exact(
                          c, event, u32{}, ResponseReadDeadlineProfile::None, u8{}, u32{});
                  }) {
        exact_terminal_response_recv =
            configured_head_candidate &&
            loop->current_terminal_response_recv_is_exact(conn,
                                                          ev,
                                                          explicit_generation,
                                                          explicit_profile,
                                                          explicit_method,
                                                          explicit_upload.upload_episode);
    }
    bool precise_fixed_upload_head_candidate = false;
    if constexpr (requires(Loop* candidate, const Connection& c, const IoEvent& event) {
                      candidate->current_positive_response_read_uses_precise_timer(
                          c, event, bool{});
                  }) {
        precise_fixed_upload_head_candidate =
            configured_head_candidate && loop->current_positive_response_read_uses_precise_timer(
                                             conn, ev, exact_terminal_response_recv);
    }
    // An old upstream CQE may still be delivered after strict HEAD has
    // abandoned and closed the backend. Never let a direct or backend-routed
    // late event re-enter parsing, release state twice, or append bytes.
    if (conn.upstream_abandoned) return;

    // io_uring wait may report -ENOBUFS after copying a lossy provided-buffer
    // prefix into upstream_recv_buf.  Such bytes are not a complete ordered
    // receive stream and must never reach the HTTP parser or downstream.
    if (ev.result == -ENOBUFS) {
        if (explicit_first_batch || explicit_progress_batch) disarm_explicit_deadline();
        loop->close_conn(conn);
        return;
    }

    if (conn.upstream_start_us != 0) {
        const u64 first_response_us = monotonic_us();
        const u64 kElapsedUs =
            first_response_us >= conn.upstream_start_us
                ? wrap_seq<ClockSeqTag>(first_response_us)
                      .distance_since(wrap_seq<ClockSeqTag>(conn.upstream_start_us))
                : 0;
        conn.upstream_us = bounded_remainder<(u64{1} << 32u)>(kElapsedUs)
                               .template to<decltype(conn.upstream_us)>();
        conn.upstream_start_us = 0;
        if constexpr (requires { loop->study_note_first_response(conn, first_response_us); }) {
            if (ev.result > 0 || conn.upstream_recv_buf.len() != 0)
                loop->study_note_first_response(conn, first_response_us);
        }
    }

    if (ev.result <= 0 && conn.upstream_recv_buf.len() == 0) {
        if (conn.response_header_timeout_armed) {
            conn.response_header_timeout_armed = false;
            if constexpr (requires { loop->timer.refresh(&conn, loop->upstream_timeout); })
                loop->timer.refresh(&conn, loop->upstream_timeout);
        }
        if (explicit_first_batch || explicit_progress_batch) disarm_explicit_deadline();
        // Post-send first-recv EOF/RST with no response byte. For a reused pooled
        // socket whose origin FIN/RST landed just after take_idle's MSG_PEEK probe,
        // the request write completed locally and the dead socket only surfaces
        // here. on_upstream_request_sent kept a retry snapshot for the reused case,
        // so an idempotent request whose full bytes are still buffered can fall back
        // to a fresh connect (request_fully_resendable inside the helper enforces
        // this, so a streamed body upload is never replayed). Otherwise fail closed
        // or publish the selected/default connect-failure response below.
        const bool reused_upstream = conn.upstream_reused;
        if (retry_reused_upstream(loop, conn)) return;
        // A reused socket may have accepted a non-idempotent request before its
        // EOF/RST. It is unsafe to replay that request, but a configured or
        // legacy default failure can still be published because no upstream
        // response or downstream response bytes exist yet.
        if (reused_upstream && conn.request_upload_complete && !conn.upstream_request_incomplete &&
            !conn.failure_policy_suppress_body && !conn.proxy_resp_started &&
            conn.resp_status == 0 && conn.resp_body_sent == 0 && conn.send_progress == 0 &&
            !conn.send_armed && conn.on_send == nullptr && !conn.upstream_send_armed &&
            conn.on_upstream_send == nullptr && !ev.more && !conn.upstream_recv_armed &&
            !conn.upstream_recv_cancel_inflight) {
            // The reused socket may have accepted this non-idempotent request
            // before closing. Keep the selected failure status/body, but close
            // downstream so pipelined bytes cannot be mistaken for a safe
            // successor after an ambiguous request outcome.
            conn.keep_alive = false;
            respond_upstream_connect_failure(loop, conn);
            return;
        }
        loop->close_conn(conn);
        return;
    }

    HttpResponseParser resp_parser;
    ParsedResponse resp;
    resp.reset();
    resp_parser.reset();
    ParseStatus ps =
        resp_parser.parse(conn.upstream_recv_buf.data(), conn.upstream_recv_buf.len(), &resp);
    if constexpr (requires { loop->proxy_header_size_allowed(conn, ps, resp_parser.header_end); }) {
        if (!loop->proxy_header_size_allowed(conn, ps, resp_parser.header_end)) {
            loop->close_conn(conn);
            return;
        }
    }
    if (ps == ParseStatus::Incomplete) {
        if (ev.result <= 0)
            ps = ParseStatus::Error;
        else {
            // This exact ID2 profile retains a proven incomplete prefix without
            // moving the original timer origin. A terminal CQE first acquires a
            // replacement Recv; F_MORE retains its live owner. Whole-batch
            // settlement publishes the copy ledger only after that succeeds.
            if (precise_fixed_upload_head_candidate) {
                if constexpr (requires(Loop* candidate, Connection& c, const IoEvent& event) {
                                  candidate->continue_response_read_deadline_after_incomplete(
                                      c, event);
                              }) {
                    conn.response_read_deadline_first_batch = false;
                    if (!loop->continue_response_read_deadline_after_incomplete(conn, ev))
                        loop->close_conn(conn);
                } else {
                    loop->close_conn(conn);
                }
                return;
            }
            // Every other terminal incomplete response has consumed its only
            // proven Recv owner and remains fail-closed.
            if (exact_terminal_response_recv) {
                disarm_explicit_deadline();
                loop->close_conn(conn);
                return;
            }
            if (!configured_head_candidate) record_reused_response_health();
            if (explicit_progress_batch) {
                if constexpr (requires(Loop* candidate, Connection& c, const IoEvent& event) {
                                  candidate->continue_response_read_deadline_after_incomplete(
                                      c, event);
                              }) {
                    if (!loop->continue_response_read_deadline_after_incomplete(conn, ev))
                        loop->close_conn(conn);
                } else {
                    loop->close_conn(conn);
                }
                return;
            } else if (explicit_first_batch) {
                // The narrow precise HeaderOnlyHead owner stays armed while
                // incomplete header fragments arrive. The timer CQE is
                // arbitrated with the complete batch, so preserve the owner
                // and continue the one-shot receive without per-fragment
                // cancel/rearm.
                if constexpr (requires(Loop* candidate, const Connection& c) {
                                  candidate->response_read_deadline_uses_precise_timer(c);
                              }) {
                    if (loop->response_read_deadline_uses_precise_timer(conn) && ev.result > 0) {
                        conn.response_read_deadline_first_batch = false;
                        conn.response_read_deadline_state =
                            ResponseReadDeadlineState::RefreshPending;
                        if (!ev.more && !loop->submit_recv_upstream(conn)) loop->close_conn(conn);
                        return;
                    }
                }
                disarm_explicit_deadline();
                loop->close_conn(conn);
                return;
            } else {
                if (!loop->submit_recv_upstream(conn)) loop->close_conn(conn);
                return;
            }
        }
    }
    if (conn.response_header_timeout_armed &&
        (ps == ParseStatus::Error || resp.status_code >= 200 || resp.status_code == 101)) {
        conn.response_header_timeout_armed = false;
        if constexpr (requires { loop->timer.refresh(&conn, loop->upstream_timeout); })
            loop->timer.refresh(&conn, loop->upstream_timeout);
    }
    if (ps == ParseStatus::Error) {
        if (try_configured_head_failure(
                ConfiguredForwardFailureDomain::ValidStatusLineHeaderFailure))
            return;
        // If the configured live-only classifier cannot admit this event
        // (notably a terminal CQE), retain the legacy reused-origin health
        // accounting and clear the one-shot marker before closing.
        record_reused_response_health();
        if (explicit_first_batch || explicit_progress_batch) disarm_explicit_deadline();
        if ((explicit_first_batch || explicit_progress_batch) &&
            (explicit_profile == ResponseReadDeadlineProfile::BodylessNonHeadContentLengthZero ||
             response_read_deadline_profile_is_fixed_upload(explicit_profile))) {
            loop->close_conn(conn);
            return;
        }
        if (conn.response_policy_id != 0) {
            reject_strict_response(loop, conn, StrictResponseRejectionCause::UpstreamParse);
            return;
        }
        detach_upstream_close_only(loop, conn);
        if (http1_request_is_head(conn)) {
            conn.send_buf.reset();
            format_static_response(conn, 502, /*keep_alive=*/false, /*headers_only=*/true);
        } else {
            static const char k502[] =
                "HTTP/1.1 502 Bad Gateway\r\n"
                "Content-Length: 11\r\n"
                "Connection: close\r\n"
                "\r\n"
                "Bad Gateway";
            conn.send_buf.reset();
            conn.send_buf.append_up_to_capacity(reinterpret_cast<const u8*>(k502),
                                                sizeof(k502) - 1);
        }
        conn.keep_alive = false;
        conn.resp_status = kStatusBadGateway;
        conn.transition_to_sending(&on_response_sent<Loop>);
        send_terminal_response(loop, conn);
        return;
    }

    const Http2Conn* passive_h2 = resolve_h2(loop, conn);
    record_passive_response_status(
        loop,
        passive_h2 ? passive_h2->async_cfg.config_ptr() : conn.request_config.config_ptr(),
        conn,
        resp.status_code);
    http_cache_observe_status(conn, resp.status_code);
    if (conn.http_cache_token.generation) {
        i64 total = 0;
        if (local_http_cache().pending(conn.http_cache_token) &&
            HttpCache::response_can_buffer(
                conn.upstream_recv_buf.data(), conn.upstream_recv_buf.len(), &total)) {
            if (range_int{conn.upstream_recv_buf.len()}.value() < total) {
                if (ev.result <= 0) {
                    local_http_cache().cancel(conn.http_cache_token);
                    conn.http_cache_token = {};
                    loop->close_conn(conn);
                    return;
                }
                if (!ev.more && !loop->submit_recv_upstream(conn)) loop->close_conn(conn);
                return;
            }
            http_cache_complete(conn, conn.upstream_recv_buf.data(), conn.upstream_recv_buf.len());
        } else {
            local_http_cache().cancel(conn.http_cache_token);
            conn.http_cache_token = {};
        }
    }

    if ((explicit_first_batch || explicit_progress_batch) &&
        (explicit_profile == ResponseReadDeadlineProfile::BodylessNonHeadContentLengthZero ||
         response_read_deadline_profile_is_fixed_upload(explicit_profile))) {
        // A fixed-upload HEAD candidate must prove a zero request prefix before
        // the configured failure classifier can run. Other explicit profiles
        // retain the legacy snapshot release at response-byte admission.
        if (explicit_profile !=
            ResponseReadDeadlineProfile::FixedContentLengthUploadHeaderOnlyHead) {
            drop_request_retry_snapshot(conn);
        }
        const bool fixed_upload = response_read_deadline_profile_is_fixed_upload(explicit_profile);
        const bool fixed_upload_head =
            explicit_profile == ResponseReadDeadlineProfile::FixedContentLengthUploadHeaderOnlyHead;
        const RouteConfig* config = conn.request_config.config_ptr();
        const bool pipeline_generation_exact =
            http1_pipeline_request_generation_upload_active_is_stable(conn,
                                                                      explicit_upload,
                                                                      explicit_profile,
                                                                      explicit_buffering,
                                                                      explicit_method,
                                                                      explicit_route_method);
        const bool owner_exact =
            pipeline_generation_exact && explicit_generation != 0 &&
            explicit_generation == conn.response_read_deadline_generation &&
            explicit_bundle_id != 0 && config != nullptr &&
            config->policy_bundle_id_is_valid(explicit_bundle_id) &&
            config->response_policy_id_is_valid(conn.response_policy_id) &&
            config->failure_policy_id_is_valid(conn.failure_policy_id) &&
            config->timeout_failure_policy_id_is_valid(conn.timeout_failure_policy_id) &&
            config->policy_bundles[range_int{explicit_bundle_id}.template to<i64>() - 1]
                    .response_policy_id == conn.response_policy_id &&
            config->policy_bundles[range_int{explicit_bundle_id}.template to<i64>() - 1]
                    .failure_policy_id == conn.failure_policy_id &&
            config->policy_bundles[range_int{explicit_bundle_id}.template to<i64>() - 1]
                    .timeout_failure_policy_id == conn.timeout_failure_policy_id &&
            config->policy_bundles[range_int{explicit_bundle_id}.template to<i64>() - 1]
                    .response_buffering == explicit_buffering &&
            (!forward_response_buffering_uses_content_length_machinery(explicit_buffering) ||
             (complete_content_length_route_method_is_admitted(explicit_route_method) &&
              (complete_content_length_request_policy_is_admitted(conn.request_policy_id) ||
               (explicit_profile == ResponseReadDeadlineProfile::BodylessNonHeadContentLengthZero &&
                explicit_method == std::to_underlying(LogHttpMethod::Get) &&
                explicit_route_method == kRouteMethodGet &&
                conn.request_policy_id ==
                    std::to_underlying(RequestPolicyId::Http11FixedTrimSpPreserveHtab))) &&
              explicit_upload.request_policy_id == conn.request_policy_id)) &&
            response_read_timeout_seconds_valid(
                config->policy_bundles[range_int{explicit_bundle_id}.template to<i64>() - 1]
                    .response_read_timeout_seconds) &&
            explicit_method == conn.req_method &&
            (fixed_upload
                 ? (fixed_upload_head
                        ? fixed_upload_head_success_proof_is_stable(conn,
                                                                    explicit_upload,
                                                                    config,
                                                                    explicit_bundle_id,
                                                                    explicit_profile,
                                                                    explicit_buffering,
                                                                    explicit_method,
                                                                    explicit_route_method,
                                                                    /*allow_retired_episode=*/false,
                                                                    exact_terminal_response_recv)
                        : response_read_deadline_fixed_upload_method_admitted(explicit_method,
                                                                              explicit_buffering) &&
                              response_read_deadline_fixed_upload_materialization_is_stable(
                                  conn,
                                  explicit_upload,
                                  explicit_profile,
                                  /*require_upload_complete=*/true,
                                  explicit_bundle_id,
                                  explicit_route_method,
                                  explicit_buffering))
                 : response_read_deadline_non_head_method_admitted(explicit_method)) &&
            response_read_deadline_route_method_matches(explicit_method, explicit_route_method) &&
            config->response_policies[range_int{conn.response_policy_id}.template to<i64>() - 1]
                    .head_mode == (fixed_upload_head ? ResponsePolicyHeadMode::SuppressBody
                                                     : ResponsePolicyHeadMode::Reject) &&
            config->failure_policies[range_int{conn.failure_policy_id}.template to<i64>() - 1]
                    .head_mode == (fixed_upload_head ? FailurePolicyHeadMode::SuppressBody
                                                     : FailurePolicyHeadMode::Reject) &&
            config->failure_policies[range_int{conn.timeout_failure_policy_id}.template to<i64>() -
                                     1]
                    .head_mode == (fixed_upload_head ? FailurePolicyHeadMode::SuppressBody
                                                     : FailurePolicyHeadMode::Reject);
        const bool strict_common =
            owner_exact && resp.version == HttpVersion::Http11 && resp.content_length_count == 1 &&
            resp.has_content_length && !resp.chunked && !resp.headers_truncated &&
            resp_parser.header_end <= conn.upstream_recv_buf.len() &&
            conn.req_http_version == std::to_underlying(HttpVersion::Http11) &&
            (fixed_upload ? conn.req_body_mode == BodyMode::ContentLength &&
                                conn.req_body_remaining == 0 && conn.request_body_fully_buffered
                          : conn.req_body_mode == BodyMode::None && conn.req_body_remaining == 0 &&
                                !conn.request_body_fully_buffered) &&
            !conn.req_body_streamed && conn.response_policy_suppress_body == fixed_upload_head &&
            conn.failure_policy_suppress_body == fixed_upload_head &&
            conn.resp_header_mutation_count == 0 && conn.resp_header_mutation_pending_count == 0 &&
            !conn.resp_header_mutation_pending_overflow && !conn.resp_header_mutation_overflow &&
            !conn.target_transform_recorded && !conn.req_path_overridden &&
            conn.req_header_override_count == 0 && !conn.req_header_override_overflow &&
            strict_response_upload_ready(conn);
        const u32 raw_header_end = resp_parser.header_end;
        const i64 raw_total = conn.buffered_response_len();
        range_int<0> buffered;
        const i64 raw_body_len = buffered.try_set(raw_total) && buffered >= raw_header_end
                                     ? (buffered - range_int{raw_header_end}).value()
                                     : -1;
        const CompleteContentLengthResponseClassification complete_content_length_classification =
            classify_complete_content_length_response(resp);
        const bool strict_cl0 = strict_common && !fixed_upload_head && resp.status_code == 200 &&
                                resp.content_length == 0 &&
                                range_int{raw_header_end}.value() == raw_total;
        const bool strict_positive_complete_buffering =
            strict_common &&
            complete_content_length_classification.response_class !=
                CompleteContentLengthResponseClass::Unsupported &&
            forward_response_buffering_uses_content_length_machinery(explicit_buffering) &&
            (fixed_upload
                 ? complete_content_length_fixed_upload_materialization_is_stable(
                       conn,
                       explicit_upload,
                       explicit_profile,
                       /*require_upload_complete=*/true,
                       explicit_bundle_id,
                       explicit_route_method,
                       explicit_buffering)
                 : response_read_deadline_non_head_method_admitted(explicit_method) &&
                       complete_content_length_route_method_is_admitted(explicit_route_method) &&
                       response_read_deadline_route_method_matches(explicit_method,
                                                                   explicit_route_method)) &&
            resp.content_length > 0 &&
            range_int{raw_header_end}.value() <= conn.upstream_recv_buf.capacity() &&
            resp.content_length <= range_constant<ResponseBodyChain::kMaxBody>().value() &&
            raw_body_len >= 0 && raw_body_len <= resp.content_length;
        const bool strict_positive_streaming_get =
            strict_common && resp.status_code == 200 && !fixed_upload &&
            explicit_buffering == ForwardResponseBufferingMode::None &&
            explicit_method == std::to_underlying(LogHttpMethod::Get) && resp.content_length > 0 &&
            range_int{raw_header_end}.value() <= conn.upstream_recv_buf.capacity() &&
            raw_body_len >= 0 && raw_body_len <= (resp.content_length);
        const bool strict_positive_head =
            strict_common && fixed_upload_head &&
            explicit_buffering == ForwardResponseBufferingMode::None && resp.status_code == 200 &&
            resp.content_length > 0 &&
            range_int{raw_header_end}.value() <= conn.upstream_recv_buf.capacity() &&
            raw_body_len >= 0 && raw_body_len <= resp.content_length;
        // This runtime seam proves only the 304 response shape and transport
        // owners. Conditional request/ETag correlation remains origin-owned.
        const bool strict_no_body_metadata_shape =
            strict_common && !fixed_upload && resp.status_code == 304 &&
            explicit_profile == ResponseReadDeadlineProfile::BodylessNonHeadContentLengthZero &&
            forward_response_buffering_uses_content_length_machinery(explicit_buffering) &&
            explicit_method == std::to_underlying(LogHttpMethod::Get) &&
            explicit_route_method == kRouteMethodGet && resp.content_length > 0 &&
            range_int{raw_header_end}.value() == raw_total && conn.pipeline_depth == 0 &&
            conn.http1_pipeline_request_generation == 0 && conn.pipeline_stash_len == 0 &&
            conn.retry_req_send_len == 0 && response_read_deadline_upstream_reuse_is_stable(conn) &&
            conn.upstream_attempts == 1 &&
            bodyless_get_keep_alive_precise_arm_is_stable(
                conn,
                explicit_upload,
                config,
                explicit_bundle_id,
                ResponseReadDeadlineOwnerPhase::ActiveAfterCopy,
                &on_upstream_response<Loop>);
        bool strict_no_body_metadata_origin_open = true;
        bool strict_no_body_metadata_exact_terminal = false;
        if (strict_no_body_metadata_shape) {
            if constexpr (requires(Loop* candidate, const Connection& c, const IoEvent& event) {
                              candidate->current_response_read_batch_keeps_origin_open(c, event);
                          }) {
                strict_no_body_metadata_origin_open =
                    loop->current_response_read_batch_keeps_origin_open(conn, ev);
            }
            if constexpr (requires(Loop* candidate, const Connection& c, const IoEvent& event) {
                              candidate->current_terminal_response_recv_is_exact(
                                  c, event, u32{}, ResponseReadDeadlineProfile::None, u8{}, u32{});
                          }) {
                strict_no_body_metadata_exact_terminal =
                    loop->current_terminal_response_recv_is_exact(conn,
                                                                  ev,
                                                                  explicit_generation,
                                                                  explicit_profile,
                                                                  explicit_method,
                                                                  explicit_upload.upload_episode);
            }
        }
        const bool strict_no_body_metadata_304 =
            strict_no_body_metadata_shape &&
            (strict_no_body_metadata_origin_open || strict_no_body_metadata_exact_terminal);
        if (!strict_cl0 && !strict_positive_complete_buffering && !strict_positive_streaming_get &&
            !strict_positive_head && !strict_no_body_metadata_304) {
            if (try_configured_head_failure(
                    ConfiguredForwardFailureDomain::CompleteUnsupportedResponse))
                return;
            record_reused_response_health();
            disarm_explicit_deadline();
            loop->close_conn(conn);
            return;
        }

        // The origin frame is fully proven before any downstream response
        // status/header/persistence byte is materialized.
        conn.resp_status = resp.status_code;
        const Http1PrebuiltResponsePurpose strict_response_purpose =
            strict_no_body_metadata_304 ? Http1PrebuiltResponsePurpose::StrictNoBodyMetadataSuccess
                                        : Http1PrebuiltResponsePurpose::None;
        if (!build_strict_response_headers(
                conn, *config, resp, strict_response_purpose, loop->is_draining())) {
            if (try_configured_head_failure(
                    ConfiguredForwardFailureDomain::CompleteUnsupportedResponse))
                return;
            record_reused_response_health();
            disarm_explicit_deadline();
            loop->close_conn(conn);
            return;
        }
        HttpResponseParser output_parser;
        ParsedResponse output_response;
        output_parser.reset();
        output_response.reset();
        const u32 output_len = conn.response_header_buf.len();
        if (output_parser.parse(conn.response_header_buf.data(), output_len, &output_response) !=
                ParseStatus::Complete ||
            output_response.version != HttpVersion::Http11 ||
            output_response.status_code != resp.status_code ||
            output_response.status_code != conn.resp_status ||
            output_response.reason.len.value() != resp.reason.len.value() ||
            (resp.reason.len.value() != 0 &&
             __builtin_memcmp(
                 output_response.reason.ptr, resp.reason.ptr, resp.reason.len.to_u64()) != 0) ||
            output_response.content_length_count != 1 ||
            output_response.content_length != resp.content_length || output_response.chunked ||
            output_parser.header_end != output_len) {
            if (try_configured_head_failure(
                    ConfiguredForwardFailureDomain::CompleteUnsupportedResponse))
                return;
            record_reused_response_health();
            disarm_explicit_deadline();
            loop->close_conn(conn);
            return;
        }

        if (strict_positive_complete_buffering || strict_positive_streaming_get) {
            // Origin persistence is independent of downstream Connection: close.
            // Only a fully framed bounded GET can later park this socket.
            conn.upstream_keep_alive = bounded_get_upstream_reuse_is_admitted(conn) &&
                                       resp.keep_alive && !resp.connection_close;
            record_reused_response_health();
            if (strict_positive_complete_buffering) {
                if constexpr (requires(Loop* candidate,
                                       Connection& c,
                                       const IoEvent& event,
                                       u32 header_end,
                                       i64 declared) {
                                  candidate->begin_complete_content_length_buffering(
                                      c, event, header_end, declared);
                              }) {
                    if (!loop->begin_complete_content_length_buffering(
                            conn, ev, raw_header_end, resp.content_length)) {
                        loop->close_conn(conn);
                    }
                } else {
                    loop->close_conn(conn);
                }
                return;
            }
            if constexpr (requires(Loop* candidate,
                                   Connection& c,
                                   const IoEvent& event,
                                   u32 header_end,
                                   i64 declared) {
                              candidate->begin_response_read_deadline_body_stream(
                                  c, event, header_end, declared);
                          }) {
                if (!loop->begin_response_read_deadline_body_stream(
                        conn, ev, raw_header_end, resp.content_length)) {
                    loop->close_conn(conn);
                    return;
                }
            } else {
                loop->close_conn(conn);
                return;
            }
            conn.resp_body_mode = BodyMode::ContentLength;
            conn.resp_body_remaining = resp.content_length;
            conn.resp_body_sent = conn.response_header_buf.len();
            conn.upstream_send_len = raw_header_end;
            conn.upstream_keep_alive = false;
            conn.proxy_resp_started = true;
            conn.transition_to_sending(&on_response_header_sent<Loop>);
            if (!client_send(
                    loop, conn, conn.response_header_buf.data(), conn.response_header_buf.len()))
                close_conn_if_live(loop, conn);
            return;
        }

        unsigned prebuilt_body_len = 0;
        if ((strict_positive_head || strict_no_body_metadata_304) &&
            !range_int{resp.content_length}.to(&prebuilt_body_len)) {
            if (try_configured_head_failure(
                    ConfiguredForwardFailureDomain::CompleteUnsupportedResponse))
                return;
            record_reused_response_health();
            disarm_explicit_deadline();
            loop->close_conn(conn);
            return;
        }
        conn.http1_prebuilt_response_layout =
            strict_positive_head          ? Http1PrebuiltResponseLayout::HeaderOnlyHead
            : strict_no_body_metadata_304 ? Http1PrebuiltResponseLayout::HeaderOnlyNoBodyStatus
                                          : Http1PrebuiltResponseLayout::FullContentLengthNonHead;
        conn.http1_prebuilt_response_purpose =
            strict_positive_head ? Http1PrebuiltResponsePurpose::StrictHeadHeaderOnly
            : strict_no_body_metadata_304
                ? Http1PrebuiltResponsePurpose::StrictNoBodyMetadataSuccess
                : Http1PrebuiltResponsePurpose::StrictNonHeadCl0Success;
        conn.http1_prebuilt_deadline_profile = explicit_profile;
        conn.http1_prebuilt_deadline_method = explicit_method;
        conn.http1_prebuilt_deadline_route_method = explicit_route_method;
        conn.http1_prebuilt_deadline_generation = explicit_generation;
        conn.http1_prebuilt_deadline_bundle_id = explicit_bundle_id;
        conn.http1_prebuilt_deadline_config.set_borrowed(config);
        conn.http1_prebuilt_deadline_upload = explicit_upload;
        conn.http1_prebuilt_header_end = output_parser.header_end;
        conn.http1_prebuilt_total_len = output_len;
        conn.http1_prebuilt_body_len = prebuilt_body_len;
        conn.http1_prebuilt_status = resp.status_code;
        record_reused_response_health();
        conn.resp_body_mode = BodyMode::None;
        conn.resp_body_remaining = 0;
        conn.resp_body_sent = 0;
        conn.upstream_send_len = 0;
        disarm_explicit_deadline();
        const u8 selected_targets = conn.upstream_recv_armed ? kUpstreamOpRecv : u8{};
        if constexpr (requires(Loop* candidate, Connection& c) {
                          candidate->begin_prebuilt_http1_response(
                              c, u8{}, Http1RequestBufferDisposition::ExistingPipeline, u32{});
                      }) {
            if (!loop->begin_prebuilt_http1_response(
                    conn,
                    selected_targets,
                    Http1RequestBufferDisposition::ExistingPipeline,
                    conn.retry_req_send_len,
                    (strict_no_body_metadata_304 ? strict_no_body_metadata_exact_terminal
                                                 : exact_terminal_response_recv)
                        ? &ev
                        : nullptr)) {
                if (conn.fd >= 0) loop->close_conn(conn);
                return;
            }
        } else {
            loop->close_conn(conn);
            return;
        }
        conn.upstream_recv_buf.reset();
        return;
    }
    if (explicit_first_batch || explicit_progress_batch) disarm_explicit_deadline();
    // A response byte is now in hand, so the request will not be replayed. Drop
    // the retry snapshot (marker and bytes) unless send_buf is still owned: a
    // stashed pipelined suffix keeps marker and bytes (the marker is its offset;
    // pipeline recovery clears it after copying), and a live response-mutation
    // snapshot loses only the marker (its bytes stay until exchange completion).
    drop_request_retry_snapshot(conn);
    record_reused_response_health();
    conn.resp_status = resp.status_code;

    // A strict policy has no interim-response or Upgrade domain.  Reject all
    // 1xx statuses before the transparent interim-discard/WebSocket branches;
    // otherwise a 103/100 could be consumed and a later final response would
    // incorrectly make the policy appear successful.
    if (conn.response_policy_id != 0 && resp.status_code >= 100 && resp.status_code < 200) {
        reject_strict_response(loop, conn);
        return;
    }

#if RUT_ENABLE_WEBSOCKET
    // 101 Switching Protocols → WebSocket/Upgrade passthrough. Forward the 101
    // response plus any bytes the backend already sent (early frames) to the
    // client, then run the connection as a transparent full-duplex tunnel.
    if (resp.status_code == 101) {
        // The client→upstream request upload must be fully drained before we can
        // pivot the upstream send slot to the tunnel: otherwise a still-pending
        // request body send completion would be misread as a tunnel send (or
        // strand the upload). A gated upgrade (GET, no body) has nothing pending.
        const bool kReqUploadPending =
            (conn.req_body_mode == BodyMode::ContentLength && conn.req_body_remaining > 0) ||
            (conn.req_body_mode == BodyMode::Chunked &&
             conn.req_chunk_parser.state != ChunkedParser::State::Complete);
        if (!conn.req_wants_upgrade || kReqUploadPending) {
            // No client upgrade intent (a misbehaving/hostile backend trying to
            // hijack the connection — installing a tunnel would forward pipelined
            // bytes raw upstream), or the request upload is not finished. Refuse.
            loop->close_conn(conn);
            return;
        }
        checked_index_range<kMaxHeaders> headers;
        if (!decltype(headers)::try_make(resp.header_count, &headers)) {
            loop->close_conn(conn);
            return;
        }
#if RUT_ENABLE_WEBSOCKET
        if (conn.is_ws_terminate_route) {
            if (conn.ws_handshake_phase != WsHandshakePhase::Prepared ||
                conn.ws_handshake_slice.empty() ||
                !ws_handshake_response_matches(resp,
                                               conn.ws_handshake_slice.data(),
                                               conn.ws_handshake_offers_len,
                                               conn.ws_subprotocol,
                                               &conn.ws_upstream_deflate)) {
                loop->close_conn(conn);
                return;
            }
            conn.ws_handshake_phase = WsHandshakePhase::Validated;
        }
#endif
        // Upstream and downstream are independent WebSocket endpoints. The
        // validated upstream agreement drives only that leg's codecs; the
        // client receives its own accepted offer in retained header storage.
        conn.resp_upgrade_is_websocket = false;
        bool resp_has_ws_ext = false;
        for (const auto i : headers) {
            const auto& header = i.at(resp.headers);
            const Str nm = header.name;
            const Str vl = header.value;
            if (ws_value_has_token(nm.ptr, nm.len.value(), "upgrade", 7)) {
                if (ws_value_has_token(vl.ptr, vl.len.value(), "websocket", 9))
                    conn.resp_upgrade_is_websocket = true;
            } else if (ws_value_has_token(nm.ptr, nm.len.value(), "sec-websocket-extensions", 24)) {
                if (vl.len.value() > 0) resp_has_ws_ext = true;
            }
        }
        if (conn.is_ws_terminate_route && resp_has_ws_ext && !conn.ws_upstream_deflate.enabled) {
            loop->close_conn(conn);  // backend negotiated an extension terminate can't process
            return;
        }
        conn.ws_upgrade_response_len = resp_parser.header_end;
        const u8* upgrade_response = conn.upstream_recv_buf.data();
        i64 upgrade_response_len = conn.ws_upgrade_response_len;
        if (conn.resp_header_mutation_count != 0) {
            if (!build_h1_forward_response_headers(
                    conn, conn.ws_upgrade_response_len, /*draining=*/false, false)) {
                loop->close_conn(conn);
                return;
            }
            upgrade_response = conn.response_header_buf.data();
            upgrade_response_len = conn.response_header_buf.len();
        }
        if (conn.is_ws_terminate_route) {
            const bool kResourcesReady = [&]() {
                if constexpr (requires(Loop* candidate, Connection& c) {
                                  candidate->alloc_ws_terminate_bufs(c);
                              }) {
                    return loop->alloc_response_header_buf(conn) &&
                           loop->alloc_ws_terminate_bufs(conn);
                }
                return false;
            }();
            if (!kResourcesReady) {
                loop->close_conn(conn);
                return;
            }
            if (upgrade_response != conn.response_header_buf.data()) {
                conn.response_header_buf.reset();
                if (range_int{
                        conn.response_header_buf.write(upgrade_response, upgrade_response_len)}
                        .value() != upgrade_response_len) {
                    loop->close_conn(conn);
                    return;
                }
            }
            char extension[192]{};
            const i64 kExtensionLength = ws_format_deflate_agreement(
                conn.ws_downstream_deflate, extension, sizeof(extension));
            if (conn.ws_downstream_deflate.enabled && !kExtensionLength) {
                loop->close_conn(conn);
                return;
            }
            const i64 kRewritten = ws_rewrite_extensions(conn.response_header_slice.data(),
                                                         conn.response_header_buf.len(),
                                                         conn.response_header_buf.len(),
                                                         conn.response_header_buf.capacity(),
                                                         {extension, kExtensionLength});
            if (!kRewritten) {
                loop->close_conn(conn);
                return;
            }
            upgrade_response_len = kRewritten;
            conn.response_header_buf.set_len(kRewritten);
            conn.ws_negotiated_subprotocol =
                ws_selected_subprotocol(conn.response_header_buf.data(), kRewritten);
            upgrade_response = conn.response_header_buf.data();
        }
        conn.ws_upgrade_sent_len = upgrade_response_len;
        conn.ws_pre_tunnel_upstream_closed = false;
        if (!ws_pause_upstream_recv(loop, conn)) {
            loop->close_conn(conn);
            return;
        }
        conn.transition_to_sending(&on_ws_101_sent<Loop>);
        conn.on_upstream_recv = &on_ws_pre_tunnel_upstream_recv<Loop>;
        if (!loop->submit_send(conn, upgrade_response, upgrade_response_len)) {
            close_conn_if_live(loop, conn);
            return;
        }
        // Stop reading from the client until the tunnel slots are installed: a
        // partial 101 send arms the client fd EPOLLIN|EPOLLOUT (and an io_uring
        // multishot recv may still be live), so client bytes arriving mid-drain
        // would dispatch with on_recv == nullptr. Use ws_stop_client_poll (not
        // ws_pause_client_recv) so epoll also drops EPOLLRDHUP — otherwise a
        // client FIN during a backpressured 101 send would spin the loop on
        // redelivered Recv/0. It preserves the 101 send's EPOLLOUT and cancels
        // the io_uring recv; on_ws_101_sent re-arms once the tunnel is up.
        if (!ws_stop_client_poll(loop, conn)) close_conn_if_live(loop, conn);
        return;
    }
#endif

    if (resp.status_code >= 100 && resp.status_code < 200 && resp.status_code != 101) {
        const auto kInterimEnd = range_int{resp_parser.header_end};
        const auto kTotal = range_int{conn.upstream_recv_buf.len()};
        if (kInterimEnd.value() < kTotal.value()) {
            range_int<0> remaining;
            if (remaining.try_set((kTotal - kInterimEnd).value())) {
                const u8* src = conn.upstream_recv_buf.data() + kInterimEnd.index();
                conn.upstream_recv_buf.reset();
                u8* dst = conn.upstream_recv_buf.write_ptr();
                __builtin_memmove(dst, src, remaining.to_u64());
                conn.upstream_recv_buf.commit(remaining.value());
                on_upstream_response<Loop>(lp, conn, ev);
                return;
            }
        }
        conn.upstream_recv_buf.reset();
        if (!loop->submit_recv_upstream(conn)) loop->close_conn(conn);
        return;
    }

    if (conn.response_policy_id != 0) {
        // This profile is deliberately narrower than transparent forwarding:
        // only an origin-form HTTP/1.1 request may select it, and the final
        // response must be a strict self-framed HTTP/1.1 response. SuppressBody
        // is the one bounded HEAD exception; it commits headers only and
        // abandons the representation stream immediately after validation.
        if (conn.req_http_version != std::to_underlying(HttpVersion::Http11) ||
            (!conn.response_policy_suppress_body &&
             conn.req_method == std::to_underlying(LogHttpMethod::Head)) ||
            (conn.response_policy_suppress_body &&
             conn.req_method != std::to_underlying(LogHttpMethod::Head)) ||
            resp.status_code == 101 || (resp.status_code >= 100 && resp.status_code < 200) ||
            conn.resp_header_mutation_count != 0 || conn.resp_header_mutation_pending_count != 0 ||
            conn.resp_header_mutation_pending_overflow || conn.resp_header_mutation_overflow ||
            !conn.request_config.config_ptr() || !strict_response_upload_ready(conn) ||
            (conn.upstream_recv_buf.len() > resp_parser.header_end &&
             range_int{conn.upstream_recv_buf.len()}.template to<i64>() -
                     range_int{resp_parser.header_end}.template to<i64>() >
                 resp.content_length) ||
            !build_strict_response_headers(conn,
                                           *conn.request_config.config_ptr(),
                                           resp,
                                           Http1PrebuiltResponsePurpose::None,
                                           loop->is_draining())) {
            reject_strict_response(loop, conn);
            return;
        }
        if (conn.response_policy_suppress_body &&
            (conn.upstream_recv_buf.len() < resp_parser.header_end ||
             range_int{conn.upstream_recv_buf.len()}.template to<i64>() -
                     range_int{resp_parser.header_end}.template to<i64>() >
                 resp.content_length)) {
            // A coalesced body may be absent or shorter than the advertised
            // representation; it is discarded below. Bytes beyond the exact
            // Content-Length are ambiguous and must fail before any header is
            // published downstream.
            reject_strict_response(loop, conn);
            return;
        }
        conn.resp_body_mode = BodyMode::ContentLength;
        conn.resp_body_remaining = resp.content_length;
        // Mirror the transparent path's upstream-pooling gate (~12087 below):
        // conn.req_keep_alive alone only says the *request* told the origin it
        // may keep the connection open. The parsed response is the origin's
        // actual answer, and an explicit `Connection: close` (or an HTTP/1.0
        // response without keep-alive, though this profile requires 1.1 above)
        // means the origin is about to close the socket regardless of what the
        // request asked for. Ignoring that here let a keep-alive client's next
        // request take a closing/dead socket from the idle pool.
        conn.upstream_keep_alive =
            conn.response_policy_suppress_body
                ? false
                : (conn.req_keep_alive && resp.keep_alive && !resp.connection_close);
        const u32 header_len = resp_parser.header_end;
        conn.upstream_send_len = header_len;
        conn.resp_body_sent = conn.response_header_buf.len();
        conn.proxy_resp_started = true;
        if (conn.response_policy_suppress_body) {
            // The representation length remains in the synthesized headers,
            // but HEAD sends no representation bytes. Close and detach the
            // upstream before publishing those headers; a delayed body or
            // late CQE therefore cannot append bytes or release the slot twice.
            conn.upstream_recv_buf.reset();
            if (!abandon_strict_upstream(loop, conn)) return;
            conn.transition_to_sending(&on_proxy_response_sent<Loop>);
            if (!client_send(
                    loop, conn, conn.response_header_buf.data(), conn.response_header_buf.len()) &&
                conn.fd >= 0)
                loop->close_conn(conn);
            return;
        }
        const bool complete = conn.resp_body_remaining == 0;
        conn.transition_to_sending(complete ? &on_proxy_response_sent<Loop>
                                            : &on_response_header_sent<Loop>);
        if (!client_send(
                loop, conn, conn.response_header_buf.data(), conn.response_header_buf.len()) &&
            conn.fd >= 0)
            loop->close_conn(conn);
        return;
    }

    if (conn.req_client_connection_close) conn.keep_alive = false;

    const bool kIsHead = (conn.req_method == std::to_underlying(LogHttpMethod::Head));
    const bool kNoBodyStatus =
        resp.status_code == 204 || resp.status_code == 205 || resp.status_code == 304;

    if (kIsHead || kNoBodyStatus) {
        conn.resp_body_mode = BodyMode::None;
        conn.resp_body_remaining = 0;
    } else if (resp.chunked) {
        conn.resp_body_mode = BodyMode::Chunked;
        conn.resp_chunk_parser.reset();
        conn.resp_body_remaining = 0;
    } else if (resp.has_content_length) {
        conn.resp_body_mode = BodyMode::ContentLength;
        conn.resp_body_remaining = resp.content_length;
    } else {
        conn.resp_body_mode = BodyMode::UntilClose;
        conn.resp_body_remaining = 0;
    }

    // Decide upstream idle-reuse eligibility now, while the parsed response is in
    // hand: reusable iff the upstream wants keep-alive and the body is self-framed
    // (None / Content-Length / chunked). A close-delimited (UntilClose) body ends
    // by the upstream closing the socket, so its fd is never reusable. The
    // completion path reads this flag to pool the fd vs. close it.
    // conn.req_keep_alive guards the REQUEST side: the proxy forwards the client's
    // request bytes (incl. its Connection header / HTTP version) verbatim upstream,
    // so a client Connection: close (or an HTTP/1.0 request) told the origin it may
    // close after responding — even if the response itself is self-framed HTTP/1.1
    // keep-alive. Pooling such an fd would race the origin's close, so refuse it.
    // NOTE: this must NOT be conn.keep_alive — that is also used for downstream
    // drain/close state, while upstream pooling follows the request and response
    // framing facts above.
    conn.upstream_keep_alive = resp.keep_alive && !resp.connection_close &&
                               conn.resp_body_mode != BodyMode::UntilClose && conn.req_keep_alive;

    // A request-policy rewrite may make the upstream request reusable while the
    // original downstream request still requires this client connection to close.
    // For the narrow native streaming shape below, serialize that downstream
    // close into a dedicated header buffer while leaving the origin framing and
    // the pooled upstream socket untouched.
    const bool force_downstream_close_header =
        request_policy_downstream_close_shape(conn) && resp.version == HttpVersion::Http11 &&
        resp.status_code == 200 && resp.content_length_count == 1 && resp.has_content_length &&
        !resp.chunked && resp.keep_alive && !resp.connection_close;

    const u32 kHeaderLen = resp_parser.header_end;
    const u32 kTotalLen = conn.upstream_recv_buf.len();
    constexpr auto one = range_constant<1>();
    constexpr auto zero = range_constant<0>();
    const auto initial_body = (range_int{kTotalLen} - range_int{kHeaderLen}).max(zero);
    const auto kInitialBodyLen = initial_body.template to<decltype(conn.upstream_recv_buf.len())>();

    if (conn.resp_header_mutation_count != 0 || force_downstream_close_header) {
        // Keep the body in upstream_recv_buf while rewritten headers drain, but
        // validate any chunk bytes already received before committing a success
        // response downstream. The streaming callback will parse the same bytes
        // with the connection-owned parser after the header send completes.
        if (conn.resp_body_mode == BodyMode::Chunked && kInitialBodyLen > 0) {
            ChunkedParser probe = conn.resp_chunk_parser;
            const auto header_slot = range_int{kHeaderLen}.min(range_constant<UINT32_MAX - 1>());
            const u8* body_start = conn.upstream_recv_buf.data() + header_slot.index();
            Http1BufferExtent pos;
            range_int<0, UINT32_MAX> body_slot;
            while (body_slot.try_set_at_most(pos, initial_body - one)) {
                i64 consumed = 0, out_start = 0, out_len = 0;
                const auto remaining = (initial_body - body_slot).max(zero);
                const ChunkStatus kChunkStatus = probe.feed(body_start + body_slot.index(),
                                                            remaining.value(),
                                                            &consumed,
                                                            &out_start,
                                                            &out_len);
                Http1BufferExtent consumed_bytes;
                if (!consumed_bytes.try_set(consumed) ||
                    !pos.try_set_at_most(body_slot + consumed_bytes, initial_body)) {
                    loop->close_conn(conn);
                    return;
                }

                if (kChunkStatus == ChunkStatus::Error) {
                    detach_upstream_close_only(loop, conn);
                    static const char k502[] =
                        "HTTP/1.1 502 Bad Gateway\r\n"
                        "Content-Length: 11\r\n"
                        "Connection: close\r\n"
                        "\r\n"
                        "Bad Gateway";
                    conn.send_buf.reset();
                    conn.send_buf.append_up_to_capacity(reinterpret_cast<const u8*>(k502),
                                                        sizeof(k502) - 1);
                    conn.keep_alive = false;
                    conn.resp_status = kStatusBadGateway;
                    conn.transition_to_sending(&on_response_sent<Loop>);
                    send_terminal_response(loop, conn);
                    return;
                }
                if (kChunkStatus == ChunkStatus::NeedMore || kChunkStatus == ChunkStatus::Done)
                    break;
            }
        }
        if (!build_h1_forward_response_headers(
                conn, kHeaderLen, loop->is_draining(), force_downstream_close_header)) {
            loop->close_conn(conn);
            return;
        }
        conn.resp_body_sent = conn.response_header_buf.len();
        // Once the rewritten header send drains, consume only the ORIGINAL
        // upstream header. The body remains in upstream_recv_buf and enters the
        // normal streaming parser without needing header-growth headroom.
        conn.upstream_send_len = kHeaderLen;
        conn.proxy_resp_started = true;
        const bool no_body =
            conn.resp_body_mode == BodyMode::None ||
            (conn.resp_body_mode == BodyMode::ContentLength && conn.resp_body_remaining == 0);
        if (no_body)
            conn.transition_to_sending(&on_proxy_response_sent<Loop>);
        else
            conn.transition_to_sending(&on_response_header_sent<Loop>);
        if (!client_send(
                loop, conn, conn.response_header_buf.data(), conn.response_header_buf.len()) &&
            conn.fd >= 0)
            loop->close_conn(conn);
        return;
    }

    if (conn.resp_body_mode == BodyMode::ContentLength && kInitialBodyLen > 0) {
        range_int<0> remaining;
        if (!remaining.try_set(conn.resp_body_remaining)) {
            loop->close_conn(conn);
            return;
        }
        const auto consume = remaining.min(range_int{kInitialBodyLen});
        conn.resp_body_remaining = (remaining - consume).value();
    }

    bool chunked_done = false;
    u32 chunked_consumed = kInitialBodyLen;
    if (conn.resp_body_mode == BodyMode::Chunked && kInitialBodyLen > 0) {
        const auto header_slot = range_int{kHeaderLen}.min(range_constant<UINT32_MAX - 1>());
        const u8* body_start = conn.upstream_recv_buf.data() + header_slot.index();
        Http1BufferExtent pos;
        range_int<0, UINT32_MAX> body_slot;
        while (body_slot.try_set_at_most(pos, initial_body - one)) {
            i64 consumed = 0, out_start = 0, out_len = 0;
            const auto remaining = (initial_body - body_slot).max(zero);
            const ChunkStatus kChunkStatus = conn.resp_chunk_parser.feed(
                body_start + body_slot.index(), remaining.value(), &consumed, &out_start, &out_len);
            Http1BufferExtent consumed_bytes;
            if (!consumed_bytes.try_set(consumed) ||
                !pos.try_set_at_most(body_slot + consumed_bytes, initial_body)) {
                loop->close_conn(conn);
                return;
            }

            if (kChunkStatus == ChunkStatus::Done) {
                chunked_done = true;
                break;
            }
            if (kChunkStatus == ChunkStatus::Error) {
                detach_upstream_close_only(loop, conn);
                static const char k502[] =
                    "HTTP/1.1 502 Bad Gateway\r\n"
                    "Content-Length: 11\r\n"
                    "Connection: close\r\n"
                    "\r\n"
                    "Bad Gateway";
                conn.send_buf.reset();
                conn.send_buf.append_up_to_capacity(reinterpret_cast<const u8*>(k502),
                                                    sizeof(k502) - 1);
                conn.keep_alive = false;
                conn.resp_status = kStatusBadGateway;
                conn.transition_to_sending(&on_response_sent<Loop>);
                send_terminal_response(loop, conn);
                return;
            }
            if (kChunkStatus == ChunkStatus::NeedMore) break;
        }
        chunked_consumed = pos.to<decltype(chunked_consumed)>();
    }

    // Refuse reuse if the upstream sent bytes beyond its self-framed body in this
    // initial buffer — an overlong/malformed response. We discard those extra bytes
    // at completion, so pooling the socket would mask the protocol violation and
    // risk desync. (On-wire leftover the backend sends later is separately caught by
    // take_idle's MSG_PEEK probe before any request goes out.)
    const bool kContentLenOverlong = conn.resp_body_mode == BodyMode::ContentLength &&
                                     range_int{kInitialBodyLen}.value() > resp.content_length;
    const bool kChunkedOverlong = conn.resp_body_mode == BodyMode::Chunked && chunked_done &&
                                  chunked_consumed < kInitialBodyLen;
    // No-body responses (HEAD / 204 / 205 / 304) must have nothing after the
    // headers; any trailing bytes mean a desynced/malformed keep-alive backend.
    const bool kNoBodyOverlong = conn.resp_body_mode == BodyMode::None && kInitialBodyLen > 0;
    if (conn.upstream_keep_alive && (kContentLenOverlong || kChunkedOverlong || kNoBodyOverlong))
        conn.upstream_keep_alive = false;

    bool body_complete = false;
    if (conn.resp_body_mode == BodyMode::None) {
        body_complete = true;
    } else if (conn.resp_body_mode == BodyMode::ContentLength) {
        body_complete = (conn.resp_body_remaining == 0);
    } else if (conn.resp_body_mode == BodyMode::Chunked) {
        body_complete = chunked_done;
    }

    i64 actual_body = range_int{kInitialBodyLen}.value();
    if (conn.resp_body_mode == BodyMode::None)
        actual_body = 0;
    else if (conn.resp_body_mode == BodyMode::ContentLength &&
             range_int{kInitialBodyLen}.value() > resp.content_length)
        actual_body = resp.content_length;
    else if (conn.resp_body_mode == BodyMode::Chunked)
        actual_body = chunked_consumed;
    range_int<0, __int128_t{UINT32_MAX} + 1> bounded_body;
    if (!bounded_body.try_set(actual_body)) {
        loop->close_conn(conn);
        return;
    }
    if (loop->is_draining() &&
        detail::stage_drain_close(
            conn.upstream_recv_buf, conn.send_buf, range_int{kHeaderLen}, bounded_body)) {
        conn.keep_alive = false;
        conn.resp_body_sent = conn.send_buf.len();
        if (body_complete)
            conn.transition_to_sending(&on_response_sent<Loop>);
        else
            conn.transition_to_sending(&on_response_header_sent<Loop>);
        conn.upstream_send_len = conn.upstream_recv_buf.len();
        send_terminal_response(loop, conn);
        return;
    }

    if constexpr (requires { loop->study_note_response_size(conn, resp.content_length); }) {
        unsigned payload_len = 0;
        if (conn.resp_body_mode == BodyMode::ContentLength &&
            range_int{resp.content_length}.to(&payload_len))
            loop->study_note_response_size(conn, payload_len);
    }

    const auto total_send = range_int{kHeaderLen} + bounded_body;
    if (!total_send.to(&conn.upstream_send_len)) {
        loop->close_conn(conn);
        return;
    }
    const i64 initial_send_len = total_send.value();
    conn.resp_body_sent = initial_send_len;

    // Response bytes are now headed to the client — past this point a timeout
    // cannot inject a 504 (the tick will close instead).
    conn.proxy_resp_started = true;

    if (body_complete) {
        conn.transition_to_sending(&on_proxy_response_sent<Loop>);
        if (!client_send(loop, conn, conn.upstream_recv_buf.data(), initial_send_len) &&
            conn.fd >= 0)
            loop->close_conn(conn);
    } else {
        conn.transition_to_sending(&on_response_header_sent<Loop>);
        if (!client_send(loop, conn, conn.upstream_recv_buf.data(), initial_send_len) &&
            conn.fd >= 0)
            loop->close_conn(conn);
    }
}

template <typename Loop>
void on_prebuilt_http1_header_sent(void* lp, Connection& conn, IoEvent ev) {
    auto* loop = static_cast<Loop*>(lp);
    if constexpr (requires {
                      loop->prebuilt_http1_header_send_completion_is_valid(conn, ev);
                      loop->complete_prebuilt_http1_header_send(conn);
                  }) {
        // io_uring's send proactor emits one completion only after the complete
        // header block drains. Validate the exact source/length before claiming
        // request completion; a stale, short, duplicate, or error event closes
        // with req_start_us still live.
        if (!loop->prebuilt_http1_header_send_completion_is_valid(conn, ev)) {
            loop->close_conn(conn);
            return;
        }
        conn.clear_slots();
        // Transfer the old request's epoch ownership before on_request_complete
        // clears req_start_us. Batch-end request-boundary admission releases it.
        conn.epoch_held = true;
        on_request_complete(loop, conn, conn.resp_status, conn.response_header_buf.len());
        if (!loop->complete_prebuilt_http1_header_send(conn)) {
            loop->close_conn(conn);
            return;
        }
    } else {
        // D2 is an internal io_uring seam only. Any accidental installation on
        // another loop fails closed rather than acquiring different semantics.
        loop->close_conn(conn);
    }
}

template <typename Loop>
void continue_http1_request_boundary(Loop* loop, Connection& conn) {
    if (conn.pipeline_stash_len > 0 && conn.recv_buf.len() > 0) {
        if (pipeline_transition_status(conn) != PipelineTransitionResult::Advanced) {
            loop->close_conn(conn);
            return;
        }
        // Shift the late bytes in their own buffer. Its capacity can exceed the
        // upstream receive slice once the downstream buffer has grown.
        if (pipeline_recover(conn) != PipelineTransitionResult::Advanced) {
            conn.pipeline_stash_len = 0;
            conn.send_buf.reset();
            loop->close_conn(conn);
            return;
        }
        conn.upstream_recv_buf.reset();
        pipeline_dispatch<Loop>(loop, conn);
        return;
    }
    const PipelineTransitionResult kTransition = pipeline_recover(conn);
    if (kTransition == PipelineTransitionResult::Advanced) {
        pipeline_dispatch<Loop>(loop, conn);
        return;
    }
    if (kTransition == PipelineTransitionResult::LimitExceeded) {
        loop->close_conn(conn);
        return;
    }
    if (conn.recv_buf.len() > 0) {
        const PipelineTransitionResult kBufferedTransition = pipeline_advance(conn);
        if (kBufferedTransition == PipelineTransitionResult::LimitExceeded) {
            loop->close_conn(conn);
            return;
        }
        pipeline_dispatch<Loop>(loop, conn);
        return;
    }
    conn.pipeline_depth = 0;
    conn.http1_pipeline_boundary_owners_settled = false;
    conn.reset_request_receive_buffer();
    conn.transition_to_reading_header(&on_header_received<Loop>);
    if constexpr (requires { loop->process_buffered_tls_input(conn); }) {
        if (loop->process_buffered_tls_input(conn)) return;
    }
    if (!loop->submit_recv(conn) && conn.uses_iouring_tls()) close_conn_if_live(loop, conn);
}

template <typename Loop>
void on_proxy_response_sent(void* lp, Connection& conn, IoEvent ev) {
    auto* loop = static_cast<Loop*>(lp);
    conn.clear_slots();

    if (ev.result < 0) {
        loop->close_conn(conn);
        return;
    }

    if (conn.response_policy_id != 0 && !strict_response_upload_ready(conn)) {
        loop->close_conn(conn);
        return;
    }
    if (!prepare_clean_strict_upstream_retirement(loop, conn)) return;
    if constexpr (requires { loop->study_note_proxy_complete(conn); })
        loop->study_note_proxy_complete(conn);

    // One-shot proxy response complete (header-only / small Content-Length that
    // finished in the first read). Release the backend concurrency slot promptly
    // — like on_response_body_sent — so keep-alive clients don't pin the slot
    // until the downstream connection closes (which would make max_inflight=1
    // shed every subsequent request even with an idle backend).
    release_upstream_slot(loop, conn);

    on_request_complete(loop, conn, conn.resp_status, conn.resp_body_sent);
    loop->epoch_leave();
    drop_response_mutation_snapshot(conn);

    if (loop->is_draining()) {
        close_conn_after_complete_response(loop, conn);
        return;
    }

    // Surplus upstream bytes beyond the one-shot response we sent
    // (upstream_send_len) mean a desynced stream — refuse reuse, mirroring
    // proxy_stream_complete. This covers bytes the backend wrote past its
    // self-framed body that wait() appended to upstream_recv_buf while the
    // downstream send was still draining (on_upstream_recv is null on this path,
    // so they'd otherwise be silently discarded by the reset below and the fd
    // pooled as reusable). A TLS proxy tail legitimately parks in this buffer.
    if (conn.upstream_recv_buf.len() > conn.upstream_send_len && !conn.tls_proxy_stream)
        conn.upstream_keep_alive = false;
    conn.upstream_recv_buf.reset();
    if constexpr (requires { loop->release_completed_proxy_receive_buffer(conn); })
        loop->release_completed_proxy_receive_buffer(conn);

    release_upstream_conn(loop, conn);  // pool for reuse if keep-alive, else close

    if (!conn.keep_alive) {
        close_conn_after_complete_response(loop, conn);
        return;
    }

    // io_uring may still own the exact old upstream recv target plus its cancel.
    // Request 1 is fully accounted and detached above; park only the request-2
    // boundary tail until the loop publishes and consumes retirement readiness.
    if constexpr (requires { loop->defer_http1_request_boundary(conn); }) {
        if (loop->defer_http1_request_boundary(conn)) return;
    }

    continue_http1_request_boundary(loop, conn);
}

}  // namespace rut
