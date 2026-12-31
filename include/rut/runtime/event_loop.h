#pragma once

#include "core/expected.h"
#include "rut/common/checked_arithmetic.h"
#include "rut/common/checked_index_range.h"
#include "rut/common/integer_conversion.h"
#include "rut/common/linear_type.h"
#include "rut/common/range_int.h"
#include "rut/common/timer_status.h"
#include "rut/common/types.h"
#include "rut/runtime/access_log.h"
#include "rut/runtime/access_log_live_producer.h"
#include "rut/runtime/background_timer.h"
#include "rut/runtime/cache_notify.h"
#include "rut/runtime/callbacks.h"
#include "rut/runtime/connection.h"
#include "rut/runtime/connection_capacity.h"
#include "rut/runtime/consistent_hash.h"
#include "rut/runtime/drain.h"
#include "rut/runtime/dynamic_timer.h"
#include "rut/runtime/endpoint_table.h"
#include "rut/runtime/error.h"
#include "rut/runtime/flight_ledger.h"
#include "rut/runtime/h1_tls_upstream.h"
#include "rut/runtime/http2_conn.h"
#include "rut/runtime/io_backend.h"
#include "rut/runtime/io_event.h"
#include "rut/runtime/jit_dispatch.h"  // jit::HandlerCtx for fire_due_timers
#include "rut/runtime/listener_context.h"
#include "rut/runtime/live_dns.h"
#include "rut/runtime/mapped_array.h"
#include "rut/runtime/metrics.h"
#include "rut/runtime/pool_handle.h"
#include "rut/runtime/rate_limit.h"
#include "rut/runtime/receive_headroom.h"
#include "rut/runtime/route_table.h"  // RouteConfig::kMaxTimers / timers[] for fire_due_timers
#include "rut/runtime/shard_control.h"
#include "rut/runtime/slice_pool.h"
#include "rut/runtime/timer_control.h"
#include "rut/runtime/timer_wheel.h"
#include "rut/runtime/tls.h"
#include "rut/runtime/traffic_capture.h"
#include "rut/runtime/upstream_concurrency.h"
#include "safecpp/checked_index_range.h"
#include <atomic>

#include <errno.h>
#include <netinet/in.h>
#include <sys/socket.h>
#ifdef __linux__
#include <sys/timerfd.h>
#endif
#include <unistd.h>  // close()

namespace rut {

namespace detail {
using CaptureSliceCount = range_int<0, UINT32_MAX + 1LL>;

template <i64 SliceSize>
[[nodiscard]] constexpr auto capture_slice_bytes(CaptureSliceCount slices) {
    return slices.scaled_by<SliceSize>();
}

template <i64 SliceSize>
[[nodiscard]] constexpr bool try_capture_mapping_bytes(CaptureSliceCount capacity, size_t* bytes) {
    return capacity != 0 && capture_slice_bytes<SliceSize>(capacity).try_to_unsigned(bytes);
}
}  // namespace detail

// CRTP base — provides submit/close/alloc methods via static dispatch.
// No virtual functions, no vtable, no RTTI. The compiler inlines everything.
//
// Derived must implement:
//   bool submit_recv_impl(Connection& c)
//   [[nodiscard]] bool submit_send_impl(Connection& c, const u8* buf, i64 len)
//   bool submit_connect_impl(Connection& c, const void* addr, u32 addr_len)
//   [[nodiscard]] bool submit_send_upstream_impl(Connection& c, const u8* buf, i64 len)
//   bool submit_recv_upstream_impl(Connection& c)
//   void close_conn_impl(Connection& c)
//   Connection* alloc_conn_impl()
//   void free_conn_impl(Connection& c)

template <typename Derived>
class EventLoopCRTP {
    friend Derived;
    EventLoopCRTP() = default;

    Derived& self() { return static_cast<Derived&>(*this); }

    ConnHandle jit_ready_head_ = ConnHandle::invalid();
    ConnHandle jit_ready_tail_ = ConnHandle::invalid();

public:
    bool allow_limited_chunked_requests = false;
    // One shard-local TLS transport retains its own SSL and fd while idle.
    bool h1_tls_reuse_enabled = false;
    ConnHandle h1_tls_idle = ConnHandle::invalid();
    bool h1_tls_idle_borrowable = false;

    void forget_h1_tls_idle(ConnHandle handle) {
        if (h1_tls_idle == handle) {
            h1_tls_idle = ConnHandle::invalid();
            h1_tls_idle_borrowable = false;
        }
    }

    void clear_h1_tls_idle() {
        const ConnHandle handle = h1_tls_idle;
        h1_tls_idle = ConnHandle::invalid();
        h1_tls_idle_borrowable = false;
        if (Connection* child = h1_tls_resolve_conn(&self(), handle)) self().close_conn(*child);
    }

    void sweep_h1_tls_idle() {
        if (!h1_tls_idle.valid()) return;
        Connection* child = h1_tls_resolve_conn(&self(), h1_tls_idle);
        H1TlsUpstream* state = child ? h1_tls_transport_state(*child) : nullptr;
        const u64 now = monotonic_us();
        if (!state || state->owner_handle.valid() || state->owner_upstream_episode != 0 ||
            h1_tls_idle_expired(now, state->parked_at_us) ||
            !h1_tls_idle_child_clean(&self(), *child, h1_tls_idle)) {
            clear_h1_tls_idle();
            return;
        }
        h1_tls_idle_borrowable = true;
    }
    LiveDnsDispatch* live_dns_dispatch = nullptr;
    PinnedConfigSlot live_dns_config{};
    LiveDnsShardSlot live_dns_slots[RouteConfig::kMaxUpstreams]{};
    bool live_dns_target(const RouteConfig* cfg, u32 id) const {
        return live_dns_dispatch && cfg == live_dns_config.config_ptr() &&
               id < RouteConfig::kMaxUpstreams && live_dns_slots[id].enabled;
    }
    u16 live_dns_cursor[kMaxForwardSites]{};
    bool pin_live_dns(Connection& c, const RouteConfig* cfg, u32 id) {
        if (!live_dns_target(cfg, id)) return false;
        const auto& snapshot = live_dns_slots[id].snapshot;
        range_int<1, __int128_t{kMaxDnsAddresses} + 1> address_count;
        if (!address_count.try_set(snapshot.count) ||
            divide_const<1000>(monotonic_us()) >= snapshot.stale_until)
            return false;
        const auto& spec = c.forward_load_balance;
        if (!forward_load_balance_valid(spec)) return false;
        if (spec.policy == LoadBalancePolicy::ConsistentHash && spec.hash_status != 1) return false;
        if (snapshot.count > 1 && spec.policy != LoadBalancePolicy::RoundRobin &&
            spec.policy != LoadBalancePolicy::ConsistentHash)
            return false;
        sockaddr_in addresses[kMaxDnsAddresses]{};
        u16 weights[kMaxDnsAddresses]{};
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < snapshot.count; ++i) {
            addresses[i.index()].sin_family = AF_INET;
            addresses[i.index()].sin_port = cfg->upstreams[id].addrs[0].sin_port;
            addresses[i.index()].sin_addr.s_addr = snapshot.addresses[i.index()];
            weights[i.index()] = 1;
        }
        u32 selected = 0;
        if (spec.policy == LoadBalancePolicy::ConsistentHash) {
            range_int<0, __int128_t{kMaxDnsAddresses} + 1> chosen;
            BackendCount eligible_count;
            if (!eligible_count.try_set(address_count.value()) ||
                !chosen.try_set(select_consistent_hash(
                    spec, addresses, weights, snapshot.count, backend_low_mask(eligible_count))))
                return false;
            selected = chosen.to<decltype(selected)>();
        } else if (snapshot.count > 1) {
            auto& cursor = live_dns_cursor
                [(range_int{spec.site} - range_constant<1>()).max(range_constant<0>()).index()];
            const auto chosen = bounded_remainder(cursor, address_count);
            selected = chosen.template to<decltype(selected)>();
            const auto next =
                bounded_remainder((chosen + range_constant<1>()).to_u64(), address_count);
            if (!next.to(&cursor)) return false;
        }
        if (selected >= snapshot.count) return false;
        c.live_dns_address = addresses[selected];
        return true;
    }

    // Lock-free RCU dynamic endpoint table bound per RouteConfig (updated
    // out-of-band via Notify/Pull without recompiling .rut). When attached to
    // the request's pinned RouteConfig and containing a group for upstream_id,
    // forward() pins an eligible IPv4/IPv6 endpoint directly from the active
    // snapshot (failing closed to 503 if empty or all draining).
    u16 preferred_zone_id = 0;
    i64 dynamic_endpoint_cursor[RouteConfig::kMaxUpstreams]{};
    i64 dynamic_endpoint_site_cursor[kMaxForwardSites]{};

    [[nodiscard]] bool has_dynamic_endpoint_group(const RouteConfig* cfg,
                                                  i64 upstream_id) const noexcept {
        if (cfg == nullptr || cfg->endpoint_table_store == nullptr) return false;
        range_int<0, RouteConfig::kMaxUpstreams> uid{};
        if (!uid.try_set(upstream_id)) return false;
        const EndpointTableSnapshot* snap = cfg->endpoint_table_store->acquire();
        if (snap == nullptr) return false;
        const EndpointAddr* eps = nullptr;
        i64 count = 0;
        return snap->find_group(uid.value(), &eps, &count);
    }

    [[nodiscard]] static bool dynamic_endpoint_less(const EndpointAddr& a,
                                                    const EndpointAddr& b) noexcept {
        if (a.family != b.family)
            return std::to_underlying(a.family) < std::to_underlying(b.family);
        const size_t kBytes = a.family == EndpointFamily::IPv4 ? 4u : 16u;
        const int kCmp = __builtin_memcmp(a.addr, b.addr, kBytes);
        if (kCmp != 0) return kCmp < 0;
        return a.port < b.port;
    }

    [[nodiscard]] bool pin_dynamic_endpoint(Connection& c,
                                            const RouteConfig* cfg,
                                            i64 upstream_id,
                                            ForwardLoadBalance spec) noexcept {
        c.clear_dynamic_endpoint();

        if (cfg == nullptr || cfg->endpoint_table_store == nullptr) return false;
        if (!forward_load_balance_valid(spec)) return false;
        if (spec.policy != LoadBalancePolicy::None &&
            spec.policy != LoadBalancePolicy::RoundRobin &&
            spec.policy != LoadBalancePolicy::ConsistentHash) {
            return false;
        }
        if (spec.policy == LoadBalancePolicy::ConsistentHash && spec.hash_status != 1) {
            return false;
        }

        range_int<0, RouteConfig::kMaxUpstreams> uid{};
        if (!uid.try_set(upstream_id)) return false;

        const EndpointTableSnapshot* snap = cfg->endpoint_table_store->acquire();
        if (snap == nullptr) return false;

        const EndpointAddr* eps = nullptr;
        i64 raw_count = 0;
        if (!snap->find_group(uid.value(), &eps, &raw_count) || eps == nullptr || raw_count <= 0) {
            return false;
        }

        range_int<1, __int128_t{kMaxEndpoints} + 1> count{};
        if (!count.try_set(raw_count)) return false;

        const bool use_zone =
            preferred_zone_id != 0 &&
            EndpointTableSnapshot::count_zone_eligible(eps, count.value(), preferred_zone_id) > 0;

        if (spec.policy == LoadBalancePolicy::ConsistentHash) {
            bool found = false;
            EndpointAddr best{};
            ConsistentHashCost best_cost{};
            for (range_int<0, __int128_t{kMaxEndpoints} + 1> i; i < count; ++i) {
                const EndpointAddr& ep = eps[i.index()];
                if (!ep.is_eligible() || ep.weight == 0) continue;
                if (use_zone && ep.zone_id != preferred_zone_id) continue;
                const u8 kFamilyByte = ep.family == EndpointFamily::IPv4   ? 4u
                                       : ep.family == EndpointFamily::IPv6 ? 6u
                                                                           : 0u;
                const i64 kAddrLen = ep.family == EndpointFamily::IPv4 ? 4 : 16;
                ConsistentHashCost cost{};
                if (!consistent_hash_score_addr(
                        spec.hash_digest, kFamilyByte, ep.addr, kAddrLen, htons(ep.port), cost)) {
                    return false;
                }
                if (!found) {
                    found = true;
                    best = ep;
                    best_cost = cost;
                    continue;
                }
                const auto candidate = cost * range_int<0, 65536>{best.weight};
                const auto incumbent = best_cost * range_int<0, 65536>{ep.weight};
                if (candidate.value() < incumbent.value() ||
                    (candidate.value() == incumbent.value() && dynamic_endpoint_less(ep, best))) {
                    best = ep;
                    best_cost = cost;
                }
            }
            if (!found) return false;
            sockaddr_storage storage{};
            i64 len = 0;
            if (!best.to_sockaddr(&storage, &len) || len <= 0) return false;
            c.dynamic_endpoint_addr = storage;
            c.dynamic_endpoint_addr_len = len;
            c.set_dynamic_endpoint_pinned(true);
            return true;
        }

        constexpr i64 kMaxTotalDynamicWeight = __int128_t{kMaxEndpoints} * 65535LL;
        using DynamicWeightSum = range_int<0, __int128_t{kMaxTotalDynamicWeight} + 1>;
        DynamicWeightSum total_weight{};
        for (range_int<0, __int128_t{kMaxEndpoints} + 1> i; i < count; ++i) {
            const EndpointAddr& ep = eps[i.index()];
            if (!ep.is_eligible() || ep.weight == 0) continue;
            if (use_zone && ep.zone_id != preferred_zone_id) continue;
            if (!total_weight.try_set_at_most(total_weight + range_int{ep.weight},
                                              range_constant<kMaxTotalDynamicWeight>())) {
                return false;
            }
        }

        range_int<1, __int128_t{kMaxTotalDynamicWeight} + 1> total_w{};
        if (!total_w.try_set(total_weight.value())) return false;

        range_int<0, kMaxForwardSites> site_idx{};
        const bool has_site = spec.site != 0;
        if (has_site) {
            const i64 raw_site = (range_int{spec.site} - range_constant<1>()).value();
            if (!site_idx.try_set(raw_site)) return false;
        }
        i64& cursor =
            has_site ? site_idx.at(dynamic_endpoint_site_cursor) : uid.at(dynamic_endpoint_cursor);
        DynamicWeightSum cur{};
        if (!cur.try_set(cursor)) cur = range_constant<0>();
        const auto pick = bounded_remainder(cur.to_u64(), total_w);
        const auto next_cur = bounded_remainder((pick + range_constant<1>()).to_u64(), total_w);
        cursor = next_cur.value();

        DynamicWeightSum cumulative{};
        for (range_int<0, __int128_t{kMaxEndpoints} + 1> i; i < count; ++i) {
            const EndpointAddr& ep = eps[i.index()];
            if (!ep.is_eligible() || ep.weight == 0) continue;
            if (use_zone && ep.zone_id != preferred_zone_id) continue;
            if (!cumulative.try_set_at_most(cumulative + range_int{ep.weight}, total_w)) {
                return false;
            }
            if (pick < cumulative) {
                sockaddr_storage storage{};
                i64 len = 0;
                if (!ep.to_sockaddr(&storage, &len) || len <= 0) return false;
                c.dynamic_endpoint_addr = storage;
                c.dynamic_endpoint_addr_len = len;
                c.set_dynamic_endpoint_pinned(true);
                return true;
            }
        }
        return false;
    }
    // This option owns only the serialized plaintext HTTP/1 response pump.
    bool response_body_idle_configured(const Connection& c) const {
        const RouteConfig* cfg = c.request_config.config_ptr();
        if (!cfg || c.upstream_idx >= cfg->upstream_count) return false;
        const auto& up = cfg->upstreams[c.upstream_idx];
        const bool body_incomplete =
            (c.resp_body_mode == BodyMode::ContentLength && c.resp_body_remaining != 0) ||
            (c.resp_body_mode == BodyMode::Chunked &&
             c.resp_chunk_parser.state != ChunkedParser::State::Complete);
        return up.response_body_idle_timeout_seconds != 0 && !up.tls.enabled && !up.http2 &&
               !c.tls_active && !c.h1_tls_upstream && c.protocol == ConnProtocol::Http11 && !c.h2 &&
               c.response_policy_id == 0 && c.failure_policy_id == 0 &&
               c.timeout_failure_policy_id == 0 && body_incomplete && c.throttle_down_bps == 0 &&
               c.http_cache_ttl == 0 && c.http_cache_mutation_host == 0 && !c.req_wants_upgrade &&
               !c.is_ws_tunnel && !c.is_ws_terminate_route && !c.is_ws_terminate &&
               c.response_read_deadline_owner_is_neutral() && c.request_upload_complete &&
               !c.upstream_request_incomplete && c.req_body_mode == BodyMode::None &&
               c.req_body_remaining == 0 && !c.req_client_has_content_length &&
               !c.req_client_has_transfer_encoding && !c.req_client_has_te &&
               !c.req_client_has_expect && !c.req_client_has_upgrade_header && !c.req_malformed &&
               !c.request_policy_body_pending && !c.request_body_fully_buffered &&
               !c.req_body_streamed && !c.is_health_probe && !c.epoch_held && c.req_start_us != 0 &&
               c.upstream_attempts != 0 && valid_upstream_episode(c.upstream_episode) &&
               !c.upstream_episode_quarantined && !c.upstream_abandoned &&
               !c.h2_proxy_recv_draining && !c.h2_proxy_synth_quarantined &&
               !c.http1_boundary_deferred &&
               c.http1_prebuilt_disposition == Http1RequestBufferDisposition::None;
    }

    void arm_response_body_idle(Connection& c) {
        if ((c.response_body_idle_armed || c.response_body_idle_expiry_pending) &&
            c.response_body_idle_episode == c.upstream_episode)
            return;
        if (!response_body_idle_configured(c) ||
            c.on_upstream_recv != &on_response_body_recvd<Derived> || c.on_send ||
            c.upstream_fd < 0 || c.fd < 0)
            return;
        c.response_body_idle_episode = c.upstream_episode;
        c.response_body_idle_armed = true;
        c.response_body_idle_expiry_pending = false;
        self().timer.refresh(&c,
                             c.request_config.config_ptr()
                                 ->upstreams[c.upstream_idx]
                                 .response_body_idle_timeout_seconds);
    }

    void disarm_response_body_idle(Connection& c) {
        if (!c.response_body_idle_armed && !c.response_body_idle_expiry_pending) return;
        c.response_body_idle_armed = false;
        c.response_body_idle_expiry_pending = false;
        c.response_body_idle_episode = 0;
        if constexpr (requires {
                          self().timer.refresh(&c, self().upstream_timeout);
                          self().keepalive_timeout;
                      })
            self().timer.refresh(&c,
                                 c.state == ConnState::Proxying ? self().upstream_timeout
                                                                : self().keepalive_timeout);
    }

    bool upstream_write_idle_scan_pending = false;

    [[nodiscard]] bool upstream_write_idle_candidate(const Connection& c,
                                                     const u8* src,
                                                     i64 len) const {
        // Only an active business upload pins request_config through the shard epoch.
        // Health probes can outlive their launching config.
        if (c.is_health_probe || !src || len == 0 ||
            (c.on_upstream_send != &on_upstream_request_sent<Derived> &&
             c.on_upstream_send != &on_request_body_sent<Derived>) ||
            c.req_start_us == 0 || c.epoch_held || c.tls_active || c.h1_tls_upstream ||
            c.protocol != ConnProtocol::Http11 || c.h2 || c.state != ConnState::Proxying ||
            c.req_body_mode != BodyMode::ContentLength || c.req_content_length == 0 ||
            c.request_policy_id != 0 || c.response_policy_id != 0 || c.failure_policy_id != 0 ||
            c.timeout_failure_policy_id != 0 || c.resp_header_mutation_count != 0 ||
            c.resp_header_mutation_overflow ||
            c.response_read_deadline_state != ResponseReadDeadlineState::None ||
            c.req_wants_upgrade || c.is_ws_tunnel || c.is_ws_terminate_route || c.is_ws_terminate ||
            c.upstream_abandoned || c.proxy_resp_started || c.fd < 0 || c.upstream_fd < 0 ||
            c.retry_req_send_len != 0 || src != c.recv_buf.data())
            return false;
        if (c.on_upstream_send == &on_upstream_request_sent<Derived> &&
            (c.req_header_end == 0 || len <= range_int{c.req_header_end}.value()))
            return false;
        const RouteConfig* cfg = c.request_config.config_ptr();
        if (!cfg || c.upstream_idx >= cfg->upstream_count) return false;
        const auto& up = cfg->upstreams[c.upstream_idx];
        return up.write_timeout_seconds != 0 && !up.tls.enabled && !up.http2;
    }

    void arm_upstream_write_idle(Connection& c, const u8* src, i64 len) {
        if (!upstream_write_idle_candidate(c, src, len)) return;
        if constexpr (requires {
                          self().backend.upstream_send_state[c.id];
                          self().timer;
                      }) {
            const auto& send = self().backend.upstream_send_state[c.id];
            if (!send_source_matches(send, src) || send.fd != c.upstream_fd ||
                send.remaining == 0 || send.upstream_episode != c.upstream_episode)
                return;
            c.upstream_write_idle_armed = true;
            c.upstream_write_idle_expiry_pending = false;
            c.upstream_write_idle_episode = c.upstream_episode;
            c.upstream_write_idle_progress_us = monotonic_us_i64();
            self().timer.refresh(
                &c, c.request_config.config_ptr()->upstreams[c.upstream_idx].write_timeout_seconds);
        }
    }

    void disarm_upstream_write_idle(Connection& c) {
        if (!c.upstream_write_idle_armed && !c.upstream_write_idle_expiry_pending) return;
        c.upstream_write_idle_armed = false;
        c.upstream_write_idle_expiry_pending = false;
        c.upstream_write_idle_episode = 0;
        c.upstream_write_idle_progress_us = 0;
        if constexpr (requires {
                          self().timer.refresh(&c, self().upstream_timeout);
                          self().keepalive_timeout;
                      })
            self().timer.refresh(&c,
                                 c.state == ConnState::Proxying ? self().upstream_timeout
                                                                : self().keepalive_timeout);
    }

    void resolve_upstream_write_idle_expiries(u32 count) {
        if (!upstream_write_idle_scan_pending) return;
        upstream_write_idle_scan_pending = false;
        if constexpr (requires {
                          self().backend.upstream_send_state[0];
                          self().timer;
                      }) {
            const auto admitted = checked_connection_count(count, connection_capacity_of(self()));
            checked_index_range<kMaxConnectionCapacity> connections;
            if (!decltype(connections)::try_make(admitted.value(), &connections))
                RUT_TRAP("connection scan count exceeds its physical domain");
            for (const ConnectionSlotIndex slot : connections) {
                Connection& c = [&]() -> Connection& {
                    if constexpr (requires { self().conns.data(); })
                        return self().conns.data()[slot.index()];
                    else
                        return self().conns[slot.index()];
                }();
                if (!c.upstream_write_idle_expiry_pending) continue;
                const auto& send = [&]() -> decltype(auto) {
                    if constexpr (requires { self().backend.upstream_send_state.data(); })
                        return self().backend.upstream_send_state.data()[slot.index()];
                    else
                        return self().backend.upstream_send_state[c.id];
                }();
                if (c.fd < 0 || c.upstream_fd < 0 || c.req_start_us == 0 || c.epoch_held ||
                    c.upstream_episode != c.upstream_write_idle_episode ||
                    send.fd != c.upstream_fd || !send_source_matches(send, c.recv_buf.data()) ||
                    send.upstream_episode != c.upstream_write_idle_episode || send.remaining == 0 ||
                    !c.request_config.pinned() ||
                    c.upstream_idx >= c.request_config.config_ptr()->upstream_count) {
                    disarm_upstream_write_idle(c);
                    continue;
                }
                const auto limit = range_int{c.request_config.config_ptr()
                                                 ->upstreams[c.upstream_idx]
                                                 .write_timeout_seconds}
                                       .template scaled_by<1'000'000>();
                const auto current_time = monotonic_us_i64();
                const auto last_progress = c.upstream_write_idle_progress_us;
                range_int<1, __int128_t{INT64_MAX} + 1> now, progress;
                if (!now.try_set(current_time) || !progress.try_set(last_progress)) {
                    disarm_upstream_write_idle(c);
                    expire_upstream_write_idle(&self(), c);
                    continue;
                }
                const auto elapsed = (now - progress).max(range_constant<0>());
                if (elapsed.value() < limit.value()) {
                    const auto remaining = (limit - elapsed).max(range_constant<0>());
                    const auto seconds = (remaining + range_constant<999'999>())
                                             .template divided_by<1'000'000>()
                                             .template to<decltype(c.request_config.config_ptr()
                                                                       ->upstreams[c.upstream_idx]
                                                                       .write_timeout_seconds)>();
                    c.upstream_write_idle_expiry_pending = false;
                    c.upstream_write_idle_armed = true;
                    self().timer.refresh(&c, seconds);
                } else {
                    disarm_upstream_write_idle(c);
                    expire_upstream_write_idle(&self(), c);
                }
            }
        }
    }

    static constexpr u32 kJitReadyBatchLimit = 64;

    // Per-loop shard limiter for @rateLimit(scope: shard). HTTP/1 and HTTP/2
    // dispatch through the same loop instance, so they intentionally share this
    // table. Keeping it on the loop (rather than in rate_limit_exceeded's
    // function-template thread_local) prevents unrelated loop instances on one
    // thread from sharing bucket state.
    RateLimiter rate_limiter{};
    // Optional native HTTP/1 service; owner outlives run and all connections.
    PasswordGateway* password_gateway = nullptr;
    // Set once after the kernel listener has been bound and before shard
    // threads accept connections. It is copied into each allocated connection.
    ListenerContext listener_context{};
    const char* grpc_web_path = nullptr;
    const char* grpc_json_path = nullptr;
    ConnHandle grpc_upstreams = ConnHandle::invalid();
    bool connect_retry_scan_pending = false;
    bool response_body_idle_expiries_pending = false;

    // An already-completed wait still suspends: never call its continuation
    // recursively from handler dispatch. One node per connection, no allocation.
    void defer_jit_handler(Connection& c) {
        if (c.jit_ready_queued) return;
        const ConnHandle self_handle = conn_handle_of(c);
        if (!self_handle.valid()) return;
        c.jit_ready_queued = true;
        c.jit_ready_generation = c.handler_gen;
        c.jit_ready_state = c.handler_state;
        c.jit_ready_prev = jit_ready_tail_;
        c.jit_ready_next = ConnHandle::invalid();
        if (Connection* tail = resolve_conn(jit_ready_tail_)) {
            tail->jit_ready_next = self_handle;
        } else {
            c.jit_ready_prev = ConnHandle::invalid();
            jit_ready_head_ = self_handle;
        }
        jit_ready_tail_ = self_handle;
    }

    void cancel_ready_jit_handler(Connection& c) {
        if (!c.jit_ready_queued) return;
        const ConnHandle self_handle = conn_handle_of(c);
        const ConnHandle prev_handle = c.jit_ready_prev;
        const ConnHandle next_handle = c.jit_ready_next;
        if (prev_handle.valid()) {
            if (Connection* prev = resolve_conn(prev_handle))
                prev->jit_ready_next = next_handle;
            else if (self_handle.valid() && jit_ready_head_ == self_handle)
                jit_ready_head_ = next_handle;
        } else {
            jit_ready_head_ = next_handle;
        }
        if (next_handle.valid()) {
            if (Connection* next = resolve_conn(next_handle))
                next->jit_ready_prev = prev_handle;
            else if (self_handle.valid() && jit_ready_tail_ == self_handle)
                jit_ready_tail_ = prev_handle;
        } else {
            jit_ready_tail_ = prev_handle;
        }
        c.jit_ready_prev = c.jit_ready_next = ConnHandle::invalid();
        c.jit_ready_queued = false;
    }

    [[nodiscard]] bool has_ready_jit_handlers() const { return jit_ready_head_.valid(); }

    static constexpr bool fetch_idle_pause_allowed(bool fetch_busy,
                                                   u32 event_count,
                                                   bool ready_handlers) {
        return fetch_busy && event_count == 0 && !ready_handlers;
    }

    void discard_ready_jit_handlers() {
        while (jit_ready_head_.valid()) {
            Connection* head = resolve_conn(jit_ready_head_);
            if (!head || !head->jit_ready_queued) {
                jit_ready_head_ = jit_ready_tail_ = ConnHandle::invalid();
                break;
            }
            cancel_ready_jit_handler(*head);
        }
    }

    [[nodiscard]] ConnHandle conn_handle_of([[maybe_unused]] const Connection& c) {
        if constexpr (requires { self().conn_generations; }) {
            return self().conn_generations.handle_of(c.id);
        } else {
            return ConnHandle::invalid();
        }
    }

    [[nodiscard]] Connection* resolve_conn([[maybe_unused]] ConnHandle handle) {
        if constexpr (requires { self().resolve_conn_impl(handle); }) {
            return self().resolve_conn_impl(handle);
        } else if constexpr (requires {
                                 self().conn_generations;
                                 self().conns[0];
                             }) {
            if (!self().conn_generations.is_live(handle)) return nullptr;
            ConnGenerationTable::SlotIndex slot;
            if (!slot.try_set(handle.index)) return nullptr;
            if constexpr (requires { self().conns.data(); }) {
                return &self().conns.data()[slot.index()];
            } else {
                return &self().conns[slot.index()];
            }
        } else {
            return nullptr;
        }
    }

    // Capture storage belongs to the shard. Keep the mapping across toggles
    // so enabling capture never has to visit existing connections.
    [[nodiscard]] bool set_capture(CaptureRing* ring) {
        auto& region = self().capture_region_;
        if (ring && !region.initialized()) {
            const auto capacity = [&] {
                if constexpr (requires { self().connection_capacity; })
                    return self().connection_capacity;
                else
                    return Derived::kMaxConns;
            }();
            size_t bytes;
            detail::CaptureSliceCount count;
            if (!count.try_set(capacity) ||
                !detail::try_capture_mapping_bytes<sizeof(CaptureSlice)>(count, &bytes) ||
                !region.init_lazy(capacity)) {
                self().capture_ring = nullptr;
                return false;
            }
        }
        self().capture_ring = ring;
        return true;
    }

    // Only borrow a slice for a live connection in this loop. In particular,
    // a snapshot or another shard can carry the same numeric slot.
    [[nodiscard]] CaptureSlice* capture_slice(const Connection& c) {
        auto& region = self().capture_region_;
        if (c.id >= region.size() || resolve_conn(conn_handle_of(c)) != &c) return nullptr;
        return &region[c.id];
    }

    [[nodiscard]] H2Handle h2_handle_of(const Connection& c) const { return c.h2.handle(); }

    [[nodiscard]] Http2Conn* resolve_h2([[maybe_unused]] H2Handle handle) {
        if constexpr (requires { self().resolve_h2_impl(handle); }) {
            return self().resolve_h2_impl(handle);
        } else if constexpr (requires { self().h2_pool; }) {
            return self().h2_pool.resolve(handle);
        } else {
            return nullptr;
        }
    }

    [[nodiscard]] Http2Conn* resolve_h2(const Connection& c) { return resolve_h2(c.h2.handle()); }

    void drain_ready_jit_handlers() {
        // Detach the batch before invoking callbacks. Closing another owner
        // cannot splice newly enqueued work into this turn. Every entry
        // resolves via non-wrapping ConnHandle so closed or reused slots are
        // rejected before dereference.
        struct Ready {
            ConnHandle handle;
            u32 generation;
            u16 state;
        };
        Ready batch[kJitReadyBatchLimit]{};
        u32 count = 0;
        while (jit_ready_head_.valid() && count < kJitReadyBatchLimit) {
            const ConnHandle head_handle = jit_ready_head_;
            Connection* head = resolve_conn(head_handle);
            if (!head || !head->jit_ready_queued) {
                jit_ready_head_ = jit_ready_tail_ = ConnHandle::invalid();
                break;
            }
            range_int<0, kJitReadyBatchLimit> slot;
            if (!slot.try_set(count)) break;
            slot.at(batch) = {head_handle, head->jit_ready_generation, head->jit_ready_state};
            count = (slot + range_constant<1>()).template to<decltype(count)>();
            cancel_ready_jit_handler(*head);
        }
        checked_index_range<kJitReadyBatchLimit> queued;
        if (!decltype(queued)::try_make(count, &queued))
            RUT_TRAP("JIT ready batch exceeds capacity");
        for (const auto i : queued) {
            Connection* resolved = resolve_conn(i.at(batch).handle);
            if (!resolved) continue;
            Connection& c = *resolved;
            if (c.fd < 0 || c.handler_gen != i.at(batch).generation ||
                c.handler_state != i.at(batch).state || c.state != ConnState::ExecHandler ||
                !c.pending_handler_fn || c.pending_yield_kind != jit::YieldKind::Send)
                continue;
            c.resume_event_kind = jit::YieldKind::Send;
            c.resume_event_result = 0;
            resume_jit_handler<Derived>(&self(), c);
        }
    }

    bool submit_recv(Connection& c) { return self().submit_recv_impl(c); }
    [[nodiscard]] bool submit_send(Connection& c, const u8* buf RUT_ASYNC_RETAINED, i64 len) {
        if (len < 0) return false;
        return self().submit_send_impl(c, buf, len);
    }
    bool submit_connect(Connection& c, const void* addr, u32 addr_len) {
        if (c.dynamic_endpoint_pinned()) {
            range_int<1, __int128_t{sizeof(sockaddr_storage)} + 1> dyn_len{};
            if (!dyn_len.try_set(c.dynamic_endpoint_addr_len)) {
                c.set_dynamic_endpoint_pinned(false);
                return false;
            }
            c.set_dynamic_endpoint_pinned(false);
            addr = &c.dynamic_endpoint_addr;
            addr_len = dyn_len.to<decltype(addr_len)>();
        } else if (c.dynamic_endpoint_addr_len != 0) {
            return false;
        } else if (live_dns_target(c.request_config.config_ptr(), c.upstream_idx)) {
            if (!c.live_dns_pinned() || c.is_health_probe || c.protocol != ConnProtocol::Http11 ||
                c.upstream_backend_idx != 0)
                return false;
            c.set_live_dns_pinned(false);
            addr = &c.live_dns_address;
            addr_len = sizeof(c.live_dns_address);
        }
        c.upstream_completed_requests = 0;
        c.reset_passive_health_observations();
        if constexpr (
            requires {
                self().pool.alloc_lease();
                self().tls_setup(c);
            } ||
            requires {
                self().pool.alloc_lease();
                self().backend.add_send_tls(c, c.send_buf.data(), 1u);
            }) {
            if ((!c.is_health_probe || !c.health_probe_tcp) && c.request_config.pinned() &&
                c.upstream_idx < c.request_config.config_ptr()->upstream_count) {
                const auto& target = c.request_config.config_ptr()->upstreams[c.upstream_idx];
                const Http2Conn* h2 = resolve_h2(c);
                if (target.tls.enabled && !target.http2 && !c.h1_tls_transport &&
                    !(h2 && h2->grpc.upstream))
                    return h1_tls_connect(&self(), c, addr, addr_len);
            }
        }
        return self().submit_connect_impl(c, addr, addr_len);
    }
    void close_conn(Connection& c) {
        const ConnHandle handle = conn_handle_of(c);
        cancel_ready_jit_handler(c);
        if (password_gateway) password_gateway->cancel(c.id);
        if (c.h1_tls_upstream) {
            h1_tls_detach(&self(), c);
            if (handle.valid() && resolve_conn(handle) != &c) return;
        }
        c.release_backend_active();
        if (c.ws_session_started && !c.ws_session_close_notified) {
            c.ws_session_close_notified = true;
            // Synchronous, exactly once while config, TLS facts and owned Close
            // metadata are still alive. Callback results cannot reopen teardown.
            if (c.ws_close_handler) c.ws_close_handler(&c, WsOpcode::Text, nullptr, 0, true);
            if (handle.valid() && resolve_conn(handle) != &c) return;
        }
        if (c.on_close) {
            auto cleanup = c.on_close;
            c.on_close = nullptr;
            cleanup(&self(), c);
            if (handle.valid() && resolve_conn(handle) != &c) return;
        }
        self().close_conn_impl(c);
    }
    // Complete the server-role TCP write half once its WebSocket Close is
    // acknowledged and all client-bound output is drained. Keep fd/slot custody
    // until the ordinary retirement path cancels outstanding kernel operations.
    bool end_ws_client_stream(Connection& c) {
        if constexpr (requires { self().end_ws_client_stream_impl(c); })
            return self().end_ws_client_stream_impl(c);
        if (c.fd < 0 || c.ws_upstream_send_pending || c.send_armed) return false;
        return ::shutdown(c.fd, SHUT_WR) == 0;
    }
    bool submit_ws_tls_shutdown(Connection& c) {
        if constexpr (requires { self().submit_ws_tls_shutdown_impl(c); })
            return self().submit_ws_tls_shutdown_impl(c);
        return false;
    }
    Connection* alloc_conn() { return self().alloc_conn_impl(); }
    void free_conn(Connection& c) {
        cancel_ready_jit_handler(c);
        if (password_gateway) password_gateway->cancel(c.id);
        self().free_conn_impl(c);
    }

    // Lazily attach a pooled HTTP/2 engine to a connection (idempotent).
    // Returns false if the per-shard h2 pool is exhausted.
    bool alloc_h2(Connection& c) {
        if constexpr (requires { self().alloc_h2_impl(c); }) return self().alloc_h2_impl(c);
        // Test/mocks and the legacy loop have no HTTP/2 pool.
        return false;
    }

    // Upstream I/O: send/recv on upstream_fd instead of fd.
    [[nodiscard]] bool submit_send_upstream(Connection& c,
                                            const u8* buf RUT_ASYNC_RETAINED,
                                            i64 len) {
        if (len < 0) return false;
        if (c.h1_tls_upstream) return h1_tls_send(&self(), c, buf, len);
        const bool submitted = self().submit_send_upstream_impl(c, buf, len);
        if (submitted) arm_upstream_write_idle(c, buf, len);
        return submitted;
    }
    bool submit_recv_upstream(Connection& c) {
        if (c.h1_tls_upstream) return h1_tls_recv(&self(), c);
        return self().submit_recv_upstream_impl(c);
    }

    // Stop watching the upstream fd for readability (used by @throttle to park the
    // proxy body pump between byte-rate windows). On backends with a persistent
    // level-triggered registration (epoll) this disarms EPOLLIN so pending
    // upstream data can't drive the pipeline past the pause; on submission-based
    // backends (io_uring) simply not re-arming the recv is enough, so this is a
    // no-op there. submit_recv_upstream re-arms on resume.
    // [[nodiscard]]: on io_uring this pause is an async cancel SQE that can fail to
    // queue under SQ pressure (returns false) — every caller MUST fail closed (or
    // explicitly (void) it where best-effort teardown is acceptable), or a failed
    // pause lets the multishot recv keep discarding upstream bytes (truncation) and
    // the defer-until-cancel-drains path can stall. The attribute turns any future
    // caller that ignores the result into a compile error. (epoll's pause can't
    // fail and returns true, so fail-closed checks are no-ops there.)
    [[nodiscard]] bool pause_upstream_recv(Connection& c) {
        if (c.h1_tls_upstream) return h1_tls_pause(&self(), c);
        if constexpr (requires { static_cast<bool>(self().pause_upstream_recv_impl(c)); }) {
            return static_cast<bool>(self().pause_upstream_recv_impl(c));
        } else if constexpr (requires { self().pause_upstream_recv_impl(c); }) {
            self().pause_upstream_recv_impl(c);
            return true;
        }
        return true;
    }

    // Per-event-type dispatch: route to typed slot.
    // Called from each concrete EventLoop's dispatch() after timer refresh.
    // Centralizes all "unexpected event" handling in one place.
    void dispatch_event(Connection& conn, const IoEvent& ev) {
        if (io_event_is_tagged_stale(ev, conn.upstream_episode)) return;
        switch (ev.type) {
            case IoEventType::Recv:
                if (conn.on_recv) {
                    conn.on_recv(&self(), conn, ev);
                } else {
                    handle_unhandled_recv(conn, ev);
                }
                break;
            case IoEventType::Send:
                if (conn.on_send) conn.on_send(&self(), conn, ev);
                break;
            case IoEventType::UpstreamRecv:
                if (conn.on_upstream_recv) {
                    conn.on_upstream_recv(&self(), conn, ev);
                } else if (ev.result < 0 && conn.state != ConnState::ReadingHeader &&
                           !conn.upstream_abandoned) {
                    // -ENOBUFS: upstream_recv_buf full, close to prevent hot-loop.
                    // Once keep-alive has returned to ReadingHeader, negative
                    // UpstreamRecv CQEs can be stale completions from a just-
                    // closed upstream fd and must not kill the client. Likewise
                    // once we've abandoned the upstream (timeout → 504): the
                    // client send is in flight and stale upstream CQEs are benign.
                    self().close_conn(conn);
                }
                // null + result >= 0: data in upstream_recv_buf, safely ignored.
                break;
            case IoEventType::UpstreamSend:
            case IoEventType::UpstreamConnect:
                if (ev.type == IoEventType::UpstreamSend && ev.aux == 0 && !ev.more &&
                    ev.upstream_episode == conn.upstream_write_idle_episode)
                    disarm_upstream_write_idle(conn);
                if (conn.on_upstream_send) conn.on_upstream_send(&self(), conn, ev);
                break;
            case IoEventType::RelayRead:
            case IoEventType::RelayWrite:
            case IoEventType::Accept:
            case IoEventType::Timeout:
            case IoEventType::HandlerTimer:
            case IoEventType::ResponseReadTimer:
            case IoEventType::L4Ready:
            case IoEventType::L4Cancel:
            case IoEventType::Count:
                // Relay completions are consumed by the concrete proactor's
                // dedicated state machine; they must never enter Recv/Send
                // callback slots. The remaining cases are inert in this
                // generic dispatcher as well.
                break;
        }
    }

    // Handle client Recv when no on_recv handler is set.
    // Centralizes drain/EOF/ENOBUFS logic — written once, correct everywhere.
    void handle_unhandled_recv(Connection& conn, const IoEvent& ev) {
        // Refused with 413 after a request-body overflow: the response is draining and
        // the connection closes behind it; nothing more to read or to fail on.
        if (conn.req_body_overflow_rejected) return;
        // The origin response owns the connection after an early response
        // abandoned the request body. Late downstream CQEs belong to the
        // discarded upload; consume them without rearming or truncating the
        // queued response send.
        if (conn.req_body_abandoned) {
            conn.reset_request_receive_buffer();
            conn.recv_paused_for_send = true;
            conn.recv_pause_rearm_pending = false;
            if constexpr (loop_backend_async_io<Derived>() &&
                          requires { self().pause_recv(conn); }) {
                if (conn.recv_armed && !conn.recv_pause_cancel_pending &&
                    !conn.recv_pause_target_inflight && !self().pause_recv(conn)) {
                    self().close_conn(conn);
                    return;
                }
            }
            return;
        }
        // A lossy successor may race the response header/body transition. Once
        // the origin response owns the connection, discard that late client CQE
        // even while no downstream send is armed between body chunks.
        const bool response_owner = preserved_response_late_recv_owner<Derived>(conn);
        if (response_owner && ev.result == -ENOBUFS && !ev.provided_ring_empty &&
            !conn.req_body_lossy_successor) {
            conn.req_body_lossy_successor = true;
            conn.keep_alive = false;
            conn.reset_request_receive_buffer();
            if constexpr (loop_backend_async_io<Derived>() &&
                          requires { self().pause_recv(conn); }) {
                if (!conn.uses_iouring_tls() && conn.recv_armed && !self().pause_recv(conn)) {
                    self().close_conn(conn);
                }
            }
            return;
        }
        if (response_owner && conn.req_body_lossy_successor &&
            (ev.result > 0 || (ev.result == -ENOBUFS && !ev.provided_ring_empty))) {
            conn.reset_request_receive_buffer();
            if constexpr (loop_backend_async_io<Derived>() &&
                          requires { self().pause_recv(conn); }) {
                if (conn.recv_armed && !conn.recv_pause_cancel_pending &&
                    !self().pause_recv(conn)) {
                    self().close_conn(conn);
                }
            }
            return;
        }
        if (ev.result > 0) {
            if constexpr (requires { self().pool.alloc_bulk_lease(); }) {
                // H2 input can arrive while a downstream send owns the slots.
                // Reserve the next complete receive without running its parser
                // or changing the pending send callback/progress.
                if (conn.protocol == ConnProtocol::Http2 &&
                    !reserve_request_receive_headroom(self().pool, conn, SlicePool::kSliceSize)) {
                    self().close_conn(conn);
                    return;
                }
            }
            // A streamed request body is still being forwarded: these bytes (already
            // appended to recv_buf by the backend) are its next chunk, which
            // on_upstream_request_sent / on_request_body_sent pick up. Keep them.
            const bool kBodyInFlight = conn.request_body_incomplete();
            if constexpr (loop_backend_async_io<Derived>() &&
                          requires { self().pause_recv(conn); }) {
                // io_uring: the multishot recv keeps filling recv_buf while the upstream
                // send drains it, and a CQE that does not fit is lost. Pause before the
                // buffer can overflow; continue_request_body resumes once it is free.
                // Plaintext only: a TLS connection never reaches here (tls_recv owns its
                // recv slot) and its overflow is in tls_in_buf, which this headroom does
                // not watch. A TLS pause was measured to move the one-write threshold
                // not at all (the burst is already queued), so TLS has no pause and
                // overflows at ~33 KB of body (ciphertext in tls_in_buf) -> 413.
                static_assert(kRequestBodyRecvHeadroom == 2 * kProvidedBufSize);
                if (kBodyInFlight && !conn.recv_paused_for_send &&
                    conn.recv_buf.write_avail() < kRequestBodyRecvHeadroom) {
                    if (!self().pause_recv(conn)) {
                        self().close_conn(conn);
                        return;
                    }
                    return;
                }
            }
            if (!conn.keep_alive && !kBodyInFlight) conn.reset_request_receive_buffer();
            // Re-arm only when io_uring multishot terminated (!recv_armed).
            // On epoll, recv_armed is always false but EPOLLIN is already
            // armed via EPOLLIN|EPOLLOUT from add_send — calling submit_recv
            // would EPOLL_CTL_MOD to EPOLLIN only, dropping EPOLLOUT and
            // stalling backpressured sends. Check on_send to guard.
            if (!conn.recv_armed && !conn.on_send) self().submit_recv(conn);
            return;
        }
        if (ev.result < 0) {
            if (ev.result == -ENOBUFS && !ev.provided_ring_empty &&
                preserved_response_drain_owner<Derived>(conn)) {
                conn.reset_request_receive_buffer();
                return;
            }
            // A response written directly still awaits its Send completion,
            // which accounts the request and closes this connection; a client
            // that read it and reset must not pre-empt that completion.
            if (conn.direct_write_completion_pending) return;
            if constexpr (loop_backend_async_io<Derived>() &&
                          requires { self().pause_recv(conn); }) {
                // io_uring: a request-body CQE overflowed recv_buf, so its uncopied
                // tail is gone. Answer 413 (and let that response drain) instead of
                // a silent close.
                const bool final_body_send_inflight =
                    final_request_body_send_inflight<Derived>(conn);
                if (ev.result == -ENOBUFS && !ev.provided_ring_empty &&
                    (conn.request_body_incomplete() || final_body_send_inflight ||
                     initial_request_send_owner<Derived>(conn) ||
                     completed_request_waiting_response_owner<Derived>(conn) ||
                     initial_connect_request_owner<Derived>(conn))) {
                    respond_request_body_overflow(&self(), conn);
                    return;
                }
            }
            self().close_conn(conn);  // -ENOBUFS: prevent busy-loop
            return;
        }
        // EOF: tolerate half-close
    }

    // --- Background timers (`timer name, every: D`) ---
    // The shard's wait is bounded by the nearest deadline. Background timers
    // do not advance the separate connection idle/keepalive wheel.
    u64 timer_deadline_ns[RouteConfig::kMaxTimers]{};  // Scheduled firing times.
    i64 timer_fire_count[RouteConfig::kMaxTimers]{};
    BackgroundTimerDispatch* timer_dispatch = nullptr;
    CacheNotifyDispatch* cache_notify_dispatch = nullptr;
    ShardReadyHeap<BackgroundTimerMessage, BackgroundTimerDispatch::kCapacity> ready_timers;
    bool local_timer_pending[RouteConfig::kMaxTimers]{};
    i64 armed_timer_generation = 0;
    u64 background_timer_deadline_ns = 0;

    u64 next_background_deadline() const {
        const u64 dynamic_deadline = dynamic_timers.next_deadline();
        const u64 deadline = background_timer_deadline_ns;
        return dynamic_deadline != 0 && (deadline == 0 || dynamic_deadline < deadline)
                   ? dynamic_deadline
                   : deadline;
    }

    using BackgroundWaitMilliseconds = u32;  // RUT_32BIT: ABI backend timeout milliseconds.
    static constexpr i64 kBackgroundInfiniteWait = range_constant<UINT32_MAX>().value();

    [[nodiscard]] i64 background_timer_wait_ms(i64 limit) const {
        range_int<0, __int128_t{UINT32_MAX} + 1> bounded_limit;
        if (!bounded_limit.try_set(limit)) return 0;
        const i64 kLimit = bounded_limit.value();
        const u64 deadline = next_background_deadline();
        if (deadline == 0) return kLimit;
        const u64 now = monotonic_ns();
        if (deadline <= now) return 0;
        u64 remaining = 0;
        if (sub_overflow(deadline, now, &remaining)) return 0;
        const u64 whole_ms = divide_const<1'000'000>(remaining);
        // epoll takes a signed millisecond timeout. Saturate before rounding.
        range_int<0, INT32_MAX> bounded_ms;
        constexpr i64 kMaxSignedWait = range_constant<INT32_MAX>().value();
        if (!bounded_ms.try_set(whole_ms)) return limit < kMaxSignedWait ? kLimit : kMaxSignedWait;
        range_int<0, 2> round_up;
        if (!round_up.try_set(remainder_const<1'000'000>(remaining) != 0 ? 1u : 0u)) return kLimit;
        const i64 ms = (bounded_ms + round_up).value();
        return ms < limit ? ms : kLimit;
    }

    bool attach_shard_work(BackgroundTimerDispatch& dispatch,
                           CacheNotifyDispatch* notify = nullptr,
                           LiveDnsDispatch* live_dns = nullptr) {
        if (self().shard_id != 0 || (notify && notify->shard_count() > 1) || live_dns) {
            if (!self().backend.enable_background_timer_wakeup()) return false;
            auto& wake = dispatch.targets[self().shard_id].wake;
            wake.context = ShardWakeChannel::encode(&self());
            wake.signal = [](ShardWakeContext* loop) {
                ShardWakeChannel::target<Derived>(loop).backend.wake_background_timers();
            };
            if (notify) notify->attach(self().shard_id, wake);
            if (live_dns) live_dns->attach(self().shard_id, wake);
        }
        cache_notify_dispatch = notify;
        live_dns_dispatch = live_dns;
        timer_dispatch = &dispatch;
        return true;
    }

    BackgroundTimerDispatch::Target* incoming_timer_target() {
        return timer_dispatch && self().shard_id != 0 ? &timer_dispatch->targets[self().shard_id]
                                                      : nullptr;
    }

    bool has_background_work() {
        auto* target = incoming_timer_target();
        return !ready_timers.empty() || (target && target->ring.has_incoming()) ||
               (cache_notify_dispatch && cache_notify_dispatch->has_incoming(self().shard_id)) ||
               (live_dns_dispatch && live_dns_dispatch->has_incoming(self().shard_id));
    }

    bool prepare_background_wait() {
        if (!timer_dispatch) return ready_timers.empty();
        auto& wake = timer_dispatch->targets[self().shard_id].wake;
        if (!wake.signal) return !has_background_work();
        return wake.prepare_wait([&] { return has_background_work(); });
    }

    void finish_background_wait() {
        if (timer_dispatch) timer_dispatch->targets[self().shard_id].wake.finish_wait();
    }

    DynamicTimers dynamic_timers;
    bool cancelled_timers[RouteConfig::kMaxTimers]{};
    i64 timer_control_generation = 0;

    void sync_timer_control() {
        const RouteConfig* cfg = pinned_config_ptr(self().config_ptr);
        const i64 generation = cfg ? cfg->timer_generation : 0;
        if (generation == timer_control_generation) return;
        timer_control_generation = generation;
        dynamic_timers.clear();
        for (auto& cancelled : cancelled_timers) cancelled = false;
    }

    DynamicTimerHandle schedule_dynamic_timer(u32 timer_index, u32 delay_ms) {
        sync_timer_control();
        const RouteConfig* cfg = pinned_config_ptr(self().config_ptr);
        if (!cfg || timer_index >= cfg->timer_count || delay_ms == 0 ||
            cancelled_timers[timer_index] ||
            (cfg->timers[timer_index].shard >= 0 &&
             range_int{cfg->timers[timer_index].shard} != self().shard_id))
            return {};
        if constexpr (requires { self().is_draining(); })
            if (self().is_draining()) return {};
        return dynamic_timers.schedule(self().shard_id,
                                       timer_index,
                                       cfg->timer_generation,
                                       deadline_after(monotonic_ns(), delay_ms));
    }

    bool cancel_dynamic_timer(DynamicTimerHandle handle) {
        sync_timer_control();
        return dynamic_timers.cancel(handle, self().shard_id);
    }

    bool reschedule_dynamic_timer(DynamicTimerHandle handle, u32 delay_ms) {
        sync_timer_control();
        if (delay_ms == 0) return false;
        if constexpr (requires { self().is_draining(); })
            if (self().is_draining()) return false;
        return dynamic_timers.reschedule(
            handle, self().shard_id, deadline_after(monotonic_ns(), delay_ms));
    }

    void fire_dynamic_timers() {
        sync_timer_control();
        if constexpr (requires { self().is_draining(); }) {
            if (self().is_draining()) {
                dynamic_timers.clear();
                return;
            }
        }
        DynamicTimers::Due due{};
        const u64 now = monotonic_ns();
        range_int<0, 9> fired;
        while (fired < 8 && dynamic_timers.pop_due(self().shard_id, now, due)) {
            const RouteConfig* cfg = pinned_config_ptr(self().config_ptr);
            if (cfg && cfg->timer_generation == due.config_generation &&
                due.timer < cfg->timer_count && !cancelled_timers[due.timer]) {
                SliceArena scratch{};
                if (scratch.init(&self().pool)) {
                    jit::HandlerCtx context{};
                    record_background_timer(BackgroundTimerEvent::Started);
                    if (now > due.deadline_ns)
                        record_background_timer(BackgroundTimerEvent::LateStart);
                    cfg->timers[due.timer].fn(nullptr, &context, nullptr, 0, &scratch);
                    scratch.destroy();
                }
            }
            if (!fired.try_set((fired + range_constant<1>()).value())) return;
        }
    }

    TimerControl timer_control() {
        TimerControl result{
            TimerControl::encode(&self()),
            [](TimerControlContext* context, const char* name, i64 len) {
                if (len < 0 || (len != 0 && !name)) return false;
                auto& loop = TimerControl::target<Derived>(context);
                loop.sync_timer_control();
                const auto* cfg = pinned_config_ptr(loop.config_ptr);
                if (!cfg) return false;
                range_int<1, sizeof(RouteConfig::TimerEntry::name)> bounded_name;
                if (!bounded_name.try_set(len)) return false;
                const Str requested{name, bounded_name};
                checked_index_range<RouteConfig::kMaxTimers> timers;
                if (!decltype(timers)::try_make(cfg->timer_count, &timers)) return false;
                for (const auto i : timers) {
                    if (!Str{i.at(cfg->timers).name, i.at(cfg->timers).name_len}.eq(requested))
                        continue;
                    i.at(loop.cancelled_timers) = true;
                    loop.dynamic_timers.cancel_callback(
                        i.template to<decltype(cfg->timer_count)>());
                    return true;
                }
                return false;
            }};
        result.schedule =
            [](TimerControlContext* context, const char* name, i64 length, i64 delay) -> i64 {
            auto& loop = TimerControl::target<Derived>(context);
            const auto fail = [](TimerScheduleFailure reason) {
                return timer_schedule_failure_code(reason);
            };
            range_int<1, __int128_t{UINT32_MAX} + 1> interval;
            if (!interval.try_set(delay)) return fail(TimerScheduleFailure::InvalidDelay);
            if (length < 0 || (length != 0 && !name))
                return fail(TimerScheduleFailure::Unavailable);
            loop.sync_timer_control();
            const auto* cfg = pinned_config_ptr(loop.config_ptr);
            if (!cfg) return fail(TimerScheduleFailure::Unavailable);
            if constexpr (requires { loop.is_draining(); })
                if (loop.is_draining()) return fail(TimerScheduleFailure::Shutdown);
            range_int<1, sizeof(RouteConfig::TimerEntry::name)> bounded_name;
            if (!bounded_name.try_set(length)) return fail(TimerScheduleFailure::Unavailable);
            const Str requested{name, bounded_name};
            checked_index_range<RouteConfig::kMaxTimers> timers;
            if (!decltype(timers)::try_make(cfg->timer_count, &timers))
                return fail(TimerScheduleFailure::Unavailable);
            for (const auto i : timers) {
                if (!Str{i.at(cfg->timers).name, i.at(cfg->timers).name_len}.eq(requested))
                    continue;
                if (i.at(loop.cancelled_timers)) return fail(TimerScheduleFailure::Cancelled);
                if (i.at(cfg->timers).shard >= 0 &&
                    range_int{i.at(cfg->timers).shard} != loop.shard_id)
                    return fail(TimerScheduleFailure::ShardMismatch);
                const auto handle = loop.schedule_dynamic_timer(
                    i.template to<decltype(cfg->timer_count)>(),
                    interval.template to<RouteConfig::NativeTimerInterval>());
                if (handle.sequence != 0) {
                    range_int<1, DynamicTimers::kSequenceLimit + 1> sequence;
                    range_int<0, 64> shard;
                    if (!sequence.try_set(handle.sequence) || !shard.try_set(handle.shard))
                        return fail(TimerScheduleFailure::SequenceExhausted);
                    const auto token = sequence * range_constant<64>() + shard;
                    return token.template to<i64>();
                }
                return fail(loop.dynamic_timers.sequence_exhausted()
                                ? TimerScheduleFailure::SequenceExhausted
                                : TimerScheduleFailure::Capacity);
            }
            return fail(TimerScheduleFailure::Unavailable);
        };
        result.change = [](TimerControlContext* context, i64 token, i64 delay, bool cancel) {
            auto& loop = TimerControl::target<Derived>(context);
            loop.sync_timer_control();
            const auto handle = loop.dynamic_timers.from_token(token, loop.shard_id);
            if (cancel) return loop.cancel_dynamic_timer(handle);
            range_int<1, __int128_t{UINT32_MAX} + 1> interval;
            if (!interval.try_set(delay)) return false;
            return loop.reschedule_dynamic_timer(handle,
                                                 interval.to<RouteConfig::NativeTimerInterval>());
        };
        return result;
    }

    void record_background_timer(BackgroundTimerEvent event) {
        if (self().metrics) self().metrics->on_background_timer(event);
    }

    void schedule_background_timers(const RouteConfig* cfg) {
        const i64 generation = cfg ? cfg->timer_generation : 0;
        const bool changed = generation != armed_timer_generation;
        armed_timer_generation = generation;
        if (changed) background_timer_deadline_ns = 0;
        if (generation == 0 || (!changed && background_timer_deadline_ns == 0)) return;
        const u64 now = monotonic_ns();
        if (!changed && now < background_timer_deadline_ns) return;

        u64 recipients = 0;
        background_timer_deadline_ns = 0;
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < cfg->timer_count; ++i) {
            const auto& entry = cfg->timers[i.index()];
            if (entry.interval_ms == 0) {
                timer_deadline_ns[i.index()] = 0;
                continue;
            }
            if (entry.shard >= 0) {
                const auto target = range_int{entry.shard}.max(range_constant<0>()).to<unsigned>();
                if (timer_dispatch ? target >= timer_dispatch->shard_count
                                   : target != self().shard_id)
                    continue;
            }
            if (changed) {
                timer_deadline_ns[i.index()] = deadline_after(now, entry.interval_ms);
            } else if (timer_deadline_ns[i.index()] != 0 && now >= timer_deadline_ns[i.index()]) {
                const u64 due_at = timer_deadline_ns[i.index()];
                const BackgroundTimerMessage message{
                    {deadline_after(due_at, entry.interval_ms), ShardWorkPriority::Normal},
                    due_at,
                    generation,
                    0,
                    i.to<unsigned>()};
                if (entry.shard < 0 || range_int{entry.shard} == self().shard_id) {
                    if (local_timer_pending[i.index()]) {
                        record_background_timer(BackgroundTimerEvent::Coalesced);
                    } else if (ready_timers.push(message)) {
                        local_timer_pending[i.index()] = true;
                    } else {
                        record_background_timer(BackgroundTimerEvent::QueueFull);
                    }
                }
                if (timer_dispatch) {
                    checked_index_range<kMaxShards> targets;
                    if (!decltype(targets)::try_make(timer_dispatch->shard_count, &targets))
                        RUT_TRAP("timer dispatch shard count exceeds capacity");
                    for (const auto shard : targets) {
                        if (shard == 0) continue;
                        if (entry.shard >= 0 && range_int{entry.shard} != shard.value()) continue;
                        const auto admission = shard.at(timer_dispatch->targets).stage(message);
                        if (admission == BackgroundTimerDispatch::Admission::Queued)
                            recipients |= bit_mask_at<u64>(shard);
                        else if (admission == BackgroundTimerDispatch::Admission::Coalesced)
                            record_background_timer(BackgroundTimerEvent::Coalesced);
                        else if (admission == BackgroundTimerDispatch::Admission::Full)
                            record_background_timer(BackgroundTimerEvent::QueueFull);
                    }
                }
                // A stalled scheduler never replays missed periods.
                timer_deadline_ns[i.index()] =
                    entry.one_shot ? 0 : deadline_after(now, entry.interval_ms);
            }
            if (timer_deadline_ns[i.index()] != 0 &&
                (background_timer_deadline_ns == 0 ||
                 timer_deadline_ns[i.index()] < background_timer_deadline_ns))
                background_timer_deadline_ns = timer_deadline_ns[i.index()];
        }
        while (recipients != 0) {
            range_int<0, kMaxShards> shard;
            if (!shard.try_set(__builtin_ctzll(recipients)))
                RUT_TRAP("timer recipient exceeds mask");
            recipients &= ~bit_mask_at<u64>(shard);
            shard.at(timer_dispatch->targets).flush();
        }
    }

    void drain_cache_notifications() {
        if (cache_notify_dispatch) cache_notify_dispatch->drain(self().shard_id);
    }

    void drain_live_dns() {
        if (!live_dns_dispatch) return;
        LiveDnsMessage message{};
        while (live_dns_dispatch->consume(self().shard_id, message)) {
            if (message.config != LiveDnsConfigToken::from_config(live_dns_config.config_ptr()) ||
                message.upstream >= RouteConfig::kMaxUpstreams)
                continue;
            live_dns_slots[message.upstream].snapshot = message.snapshot;
        }
    }

    void fire_due_timers() {
        fire_dynamic_timers();
        sync_timer_control();
        const RouteConfig* cfg = pinned_config_ptr(self().config_ptr);
        auto* incoming = incoming_timer_target();
        bool draining = false;
        if constexpr (requires { self().is_draining(); }) draining = self().is_draining();
        if (draining) background_timer_deadline_ns = 0;
        if (incoming) {
            BackgroundTimerMessage batch[BackgroundTimerDispatch::kCapacity];
            const i32 count = incoming->ring.drain(batch, ready_timers.available());
            for (::safecpp::range_int<0, INT32_MAX + 1LL> i; i < count; ++i) {
                if (!ready_timers.push(batch[i.index()])) {
                    incoming->acknowledge(batch[i.index()]);
                    record_background_timer(BackgroundTimerEvent::QueueFull);
                }
            }
        } else if (!draining) {
            schedule_background_timers(cfg);
        }

        constexpr i32 kCallbacksPerTurn = 8;
        BackgroundTimerMessage message;
        for (::safecpp::range_int<0, __int128_t{kCallbacksPerTurn} + 1> i;
             i < kCallbacksPerTurn && ready_timers.pop(message);
             ++i) {
            if (incoming)
                incoming->acknowledge(message);
            else
                local_timer_pending[message.timer] = false;
            if (draining) continue;
            if (!cfg || message.generation != cfg->timer_generation) {
                record_background_timer(BackgroundTimerEvent::Stale);
                continue;
            }
            if (cancelled_timers[message.timer]) continue;
            jit::HandlerCtx ctx{};
            SliceArena scratch{};
            if (!scratch.init(&self().pool)) continue;
            const u64 now = monotonic_ns();
            if (message.schedule.expires_before_start(now, ShardDeadlinePolicy::Hard)) {
                record_background_timer(BackgroundTimerEvent::Expired);
                scratch.destroy();
                continue;
            }
            record_background_timer(BackgroundTimerEvent::Started);
            if (now > message.due_at_ns) record_background_timer(BackgroundTimerEvent::LateStart);
            cfg->timers[message.timer].fn(nullptr, &ctx, nullptr, 0, &scratch);
            scratch.destroy();
            auto& count = timer_fire_count[message.timer];
            if (count < INT64_MAX) {
                range_int<INT64_MIN, __int128_t{INT64_MAX} + 1> current{count};
                count = (++current).value();
            }
        }
    }

    // --- Active HTTP health-check probes ---
    // Per-upstream probe deadlines, mirroring timer_deadline_ns. Re-armed (from
    // activation) whenever the active config changes. Each backend bounds issue
    // by its submission capacity and reclaims probes using its own I/O lifetime.
    u64 health_probe_deadline_ns[RouteConfig::kMaxUpstreams]{};
    u64 health_probe_last_issue_ns[RouteConfig::kMaxUpstreams][UpstreamTarget::kMaxBackends]{};
    bool health_probe_issued[RouteConfig::kMaxUpstreams][UpstreamTarget::kMaxBackends]{};
    u8 health_probe_backend_cursor[RouteConfig::kMaxUpstreams]{};
    [[nodiscard]] static u64 deadline_after(u64 now, u32 interval_ms) {
        const u64 delay = range_int(interval_ms).scaled_by<1'000'000>().to_u64();
        u64 deadline = 0;
        if (add_overflow(now, delay, &deadline)) return UINT64_MAX;
        return deadline;
    }
    PinnedConfigSlot health_armed_config{};
    u64 health_armed_identity = 0;
    u32 health_probe_sweep_cursor = 0;

    // Detect a config swap (first install or hot reload) and, if so, reset the
    // per-shard health verdicts and re-arm the per-upstream probe deadlines from
    // now. Returns true iff a swap was just handled.
    //
    // BackendHealth is thread_local and keyed only by NUMERIC (upstream_idx,
    // backend_idx) with no config pin; active_down has no timed expiry. After a
    // hot reload the same numeric slot can mean a different endpoint, so a stale
    // verdict (or a passive eject) would wrongly suppress the new backend — and
    // if the new config disables health checks there is no future probe to clear
    // it. Resetting here gives the new config a clean slate. (probe_in_flight is
    // intentionally NOT reset — see reset_backend_health.)
    //
    // The run loop calls this on startup and immediately after every
    // poll_command() so the reset happens the instant a config is installed, not
    // a tick later when the 1 Hz sweep first runs — otherwise requests accepted
    // in that window would route off stale numeric-slot verdicts. It advances
    // health_armed_config, so the subsequent sweep on the Timeout path sees no
    // change and does NOT double-reset (reset happens exactly once per swap).
    // Runs before request dispatch on both backends.
    bool arm_health_on_config_change() {
        const RouteConfig* cfg = pinned_config_ptr(self().config_ptr);
        if (cfg == health_armed_config.config_ptr() &&
            (cfg == nullptr || cfg->http_cache_identity == health_armed_identity))
            return false;
        health_armed_config.set_borrowed(cfg);
        health_armed_identity = cfg ? cfg->http_cache_identity : 0;
        if (password_gateway) password_gateway->net_clients.adopt_config(cfg);
        health_probe_sweep_cursor = 0;
        reset_backend_health();
        if (cfg != nullptr) {
            const u64 now = monotonic_ns();
            const i64 m = range_int{cfg->upstream_count}
                              .min(range_constant<RouteConfig::kMaxUpstreams>())
                              .value();
            for (::safecpp::range_int<0> u; u < m; ++u) {
                health_probe_deadline_ns[u.index()] =
                    deadline_after(now, cfg->upstreams[u.index()].hc_interval_ms);
                health_probe_backend_cursor[u.index()] = 0;
                for (::safecpp::range_int<0, __int128_t{UpstreamTarget::kMaxBackends} + 1> b;
                     b < UpstreamTarget::kMaxBackends;
                     ++b) {
                    health_probe_last_issue_ns[u.index()][b.index()] = now;
                    health_probe_issued[u.index()][b.index()] = false;
                }
            }
        }
        return true;
    }

    void sweep_health_probes() {
        // A swap detected here just reset + re-armed deadlines; probes wait for
        // the next tick. In the run loop the swap is normally already absorbed by
        // arm_health_on_config_change() right after poll_command(), so this is a
        // no-op there — but tests drive sweep_health_probes() directly, where this
        // is the install path.
        if (arm_health_on_config_change()) return;
        const RouteConfig* cfg = pinned_config_ptr(self().config_ptr);
        const u64 now = monotonic_ns();
        if (cfg == nullptr || cfg->upstream_count == 0) return;
        if constexpr (requires { self().is_draining(); }) {
            if (self().is_draining()) return;
        }
        // Loops that opt out still perform generation-aware health resets.
        if constexpr (!Derived::kSupportsHealthProbe) {
            return;
        } else {
            const u32 n = cfg->upstream_count < RouteConfig::kMaxUpstreams
                              ? cfg->upstream_count
                              : RouteConfig::kMaxUpstreams;
            // Bound probes issued this sweep. A full fan-out (kMaxUpstreams ×
            // kMaxBackendsPerUpstream) far exceeds the epoll backend's FIXED
            // pending-completion ring (kPendingCap): each probe's synchronous
            // connect can queue one immediate completion, and the ring silently
            // drops anything past kPendingCap. A dropped completion strands a
            // healthy probe as probe_in_flight until the timer reaps it as a
            // FAILURE — wrongly marking a live backend down. So cap probes per
            // sweep AND reserve ring headroom for real traffic's immediate sends
            // (which share this same ring across the whole dispatch batch).
            // Upstreams we cannot fully cover keep their (already-due) deadline,
            // so the NEXT 1s tick retries them; probe_in_flight makes the retry
            // idempotent for backends already launched. No health coverage is
            // dropped — only deferred by a tick under heavy fan-out. A rotating
            // cursor resumes at the first deferred upstream, so low-index upstreams
            // that complete quickly cannot consume the whole budget every tick.
            static constexpr u32 kMaxProbesPerSweep = 32;
            static constexpr u32 kProbePendingReserve = 16;
            range_int<0, __int128_t{kMaxProbesPerSweep} + 1> budget =
                range_constant<kMaxProbesPerSweep>();
            if constexpr (requires { self().health_probe_issue_budget(); }) {
                const u32 available = self().health_probe_issue_budget();
                budget = range_int{available}.min(budget);
            } else {
                const auto available = (range_int{self().backend.kPendingCap} -
                                        range_constant<kProbePendingReserve>() -
                                        range_int{self().backend.pending_count})
                                           .max(range_constant<0>());
                budget = available.min(budget);
            }
            range_int<1, __int128_t{RouteConfig::kMaxUpstreams} + 1> active_count;
            range_int<0, RouteConfig::kMaxUpstreams> start;
            if (active_count.try_set(n))
                start = bounded_remainder(health_probe_sweep_cursor, active_count);
            const auto wrapped_sum = [](auto left, auto right, auto modulus, auto* result) {
                if (result == nullptr) return false;
                range_int<1, __int128_t{UINT32_MAX} + 1> positive;
                if (!positive.try_set(range_int{modulus}.value())) return false;
                const auto sum = range_int{left} + range_int{right};
                const auto remainder = bounded_remainder(sum.to_u64(), positive);
                if constexpr (requires { result->try_set(remainder.value()); })
                    return result->try_set(remainder.value());
                else
                    return remainder.to(result);
            };
            auto next_cursor = start;
            bool cursor_advanced = false;
            checked_index_range<RouteConfig::kMaxUpstreams> upstreams;
            if (!decltype(upstreams)::try_make(n, &upstreams))
                RUT_TRAP("probe sweep exceeds upstream capacity");
            for (const auto scanned : upstreams) {
                range_int<0, RouteConfig::kMaxUpstreams> u;
                if (!wrapped_sum(start, scanned, n, &u)) return;
                const UpstreamTarget& up = u.at(cfg->upstreams);
                if (!up.hc_enabled) continue;
                if (up.hc_unhealthy_interval_ms != 0 || up.hc_concurrency != 0) {
                    range_int<0, 2 * __int128_t{UpstreamTarget::kMaxBackends} + 1> in_flight;
                    if (up.hc_concurrency != 0) {
                        for (range_int<0, __int128_t{UpstreamTarget::kMaxBackends} + 1> b;
                             b < UpstreamTarget::kMaxBackends;
                             ++b)
                            if (probe_in_flight(u.template to<u16>(),
                                                b.template to<decltype(up.addr_count)>()))
                                ++in_flight;
                    }
                    range_int<1, __int128_t{UpstreamTarget::kMaxBackends} + 1> count;
                    if (!count.try_set(up.addr_count)) continue;
                    const auto first =
                        bounded_remainder(health_probe_backend_cursor[u.index()], count);
                    bool issued_here = false;
                    checked_index_range<UpstreamTarget::kMaxBackends> backends;
                    if (!decltype(backends)::try_make(count.value(), &backends))
                        RUT_TRAP("probe sweep exceeds backend capacity");
                    for (const auto scanned_backend : backends) {
                        range_int<0, UpstreamTarget::kMaxBackends> b;
                        if (!wrapped_sum(first, scanned_backend, count, &b)) return;
                        if (up.weights[b.index()] == 0 ||
                            probe_in_flight(u.template to<u16>(),
                                            b.template to<decltype(up.addr_count)>()))
                            continue;
                        const bool kDown = probe_backend_latched_down(
                            u.template to<u16>(), b.template to<decltype(up.addr_count)>());
                        if (up.hc_interval_ms == 0 && !kDown) {
                            health_probe_issued[u.index()][b.index()] = false;
                            continue;
                        }
                        const auto cadence = up.hc_unhealthy_interval_ms != 0 &&
                                                     health_probe_issued[u.index()][b.index()] &&
                                                     kDown
                                                 ? up.hc_unhealthy_interval_ms
                                                 : up.hc_interval_ms;
                        if (now < deadline_after(health_probe_last_issue_ns[u.index()][b.index()],
                                                 cadence))
                            continue;
                        if (up.hc_concurrency != 0 && in_flight >= up.hc_concurrency) break;
                        if (budget == 0) {
                            health_probe_backend_cursor[u.index()] = b.template to<u8>();
                            health_probe_sweep_cursor =
                                u.template to<decltype(health_probe_sweep_cursor)>();
                            if (issued_here &&
                                !wrapped_sum(u, range_constant<1>(), n, &health_probe_sweep_cursor))
                                return;
                            return;
                        }
                        if (start_health_probe(&self(),
                                               u.template to<u16>(),
                                               b.template to<decltype(up.addr_count)>())) {
                            --budget;
                            ++in_flight;
                            issued_here = true;
                            health_probe_last_issue_ns[u.index()][b.index()] = monotonic_ns();
                            health_probe_issued[u.index()][b.index()] = true;
                            u32 next_backend = 0;
                            if (!wrapped_sum(b, range_constant<1>(), count, &next_backend) ||
                                !range_int{next_backend}.to(
                                    &health_probe_backend_cursor[u.index()]))
                                return;
                        }
                    }
                    if (!wrapped_sum(u, range_constant<1>(), n, &next_cursor)) return;
                    cursor_advanced = true;
                    continue;
                }
                if (now < health_probe_deadline_ns[u.index()]) continue;
                if (budget == 0) {
                    // Out of budget: resume here next tick.
                    health_probe_sweep_cursor =
                        u.template to<decltype(health_probe_sweep_cursor)>();
                    return;
                }
                bool all_issued = true;
                checked_index_range<UpstreamTarget::kMaxBackends> backends;
                if (!decltype(backends)::try_make(up.addr_count, &backends)) continue;
                for (const auto b : backends) {
                    if (up.weights[b.index()] == 0) continue;
                    if (probe_in_flight(u.template to<u16>(),
                                        b.template to<decltype(up.addr_count)>()))
                        continue;
                    if (budget == 0) {
                        all_issued = false;
                        break;
                    }
                    if (start_health_probe(&self(),
                                           u.template to<u16>(),
                                           b.template to<decltype(up.addr_count)>())) {
                        budget--;
                    } else {
                        all_issued = false;
                    }
                }
                // Re-arm from now (not the missed deadline) to avoid a catch-up
                // burst after a stall, mirroring fire_due_timers — but only once
                // this upstream is fully covered. If budget ran out mid-upstream,
                // leave the (past) deadline so the next tick re-probes the rest.
                if (all_issued)
                    health_probe_deadline_ns[u.index()] = deadline_after(now, up.hc_interval_ms);
                if (all_issued) {
                    if (!wrapped_sum(u, range_constant<1>(), n, &next_cursor)) return;
                    cursor_advanced = true;
                } else if (budget == 0) {
                    health_probe_sweep_cursor =
                        u.template to<decltype(health_probe_sweep_cursor)>();
                    return;
                }
            }
            if (cursor_advanced)
                health_probe_sweep_cursor =
                    next_cursor.template to<decltype(health_probe_sweep_cursor)>();
        }
    }
};

template <typename Backend>
struct EventLoop : EventLoopCRTP<EventLoop<Backend>> {
    Backend backend;
    TimerWheel timer;
    u32 shard_id = 0;
    // Shared cross-shard limiter for @rateLimit(scope: global) rules. Null ->
    // global rules degrade to per-shard. main.cc points every shard at one
    // shared instance.
    GlobalRateLimiter* global_rl = nullptr;
    // Shared per-upstream concurrency gauge for max-inflight limiting (null =
    // unlimited). main.cc points every shard at one shared instance.
    UpstreamConcurrency* upstream_cc = nullptr;
    bool upstream_acquire(u16 uid, u32 max) {
        return upstream_cc ? upstream_cc->try_acquire(uid, max) : true;
    }
    void upstream_release(u16 uid) {
        if (upstream_cc) upstream_cc->release(uid);
    }

private:
    // Cross-thread state — main thread writes (stop/drain), shard thread reads.
    // All access via std::atomic for portability (ARM weak memory model).
    // draining_ is the release/acquire gate: drain_start_/drain_period_ are
    // written with relaxed ordering before draining_ is stored with release,
    // so the shard thread sees consistent values after acquiring draining_.
    std::atomic<bool> running_;
    std::atomic<bool> draining_;
    std::atomic<u64> drain_start_;   // monotonic seconds when drain began
    std::atomic<i64> drain_period_;  // seconds until force-close

public:
    static constexpr u32 kMaxConns = kDefaultConnectionCapacity;
    // Zero means per-connection storage has not been initialized.
    u32 connection_capacity = 0;
    static constexpr u32 kDefaultKeepaliveTimeout = 60;
    // Deadline (seconds; coarse 1s timer-wheel resolution) for a connection in
    // the Proxying state. SCOPE: the post-connect phase only — from the upstream
    // connect completing, through request-send, until the upstream's first
    // response bytes. Firing before any response reached the client
    // (!proxy_resp_started) → 504; after streaming started → close (truncate).
    // Does NOT bound TCP connect establishment: the timer flips to this value
    // only on the first upstream I/O event (connect completion), so a *hung
    // connect* is still bounded by keepalive_timeout (ECONNREFUSED is immediate,
    // so this rarely matters). Idle keep-alive uses keepalive_timeout — a
    // separate knob. TODO: a dedicated connect-timeout if hung connects matter.
    static constexpr u32 kDefaultUpstreamTimeout = 30;
    static constexpr bool kSupportsEventYieldResume = false;
    SlicePool
        pool;  // per-shard buffer pool (3 slices max per connection: recv + send + upstream_recv)
    MappedArray<Connection> conns;
    ConnGenerationTable conn_generations;
    MappedArray<ConnectionSlotIndex> free_stack;
    u32 free_top = 0;
    ConnectionSlotCount handler_retired_count;

    // Pending-free list: slots closed during the current dispatch batch.
    // Moved to free_stack (and deferred slices returned to pool) after the
    // next wait() cycle, which submits cancel SQEs and harvests CQEs so
    // the kernel no longer references the buffers.
    MappedArray<ConnectionSlotIndex> pending_free;
    u32 pending_free_count = 0;

    // Deferred accepts: accepted fds that couldn't be allocated during
    // dispatch because all slots were in pending_free. Retried after the
    // batch finishes and reclaim_pending() frees slots.
    static constexpr u32 kMaxDeferredAccepts = 64;
    i32 deferred_accepts[kMaxDeferredAccepts];
    u32 deferred_accept_addrs[kMaxDeferredAccepts];
    u16 deferred_accept_ports[kMaxDeferredAccepts];
    u32 deferred_accept_count;

    u32 keepalive_timeout = kDefaultKeepaliveTimeout;
    u32 upstream_timeout = kDefaultUpstreamTimeout;
    i32 listen_fd = -1;  // stored for drain: close to stop kernel routing new connections
    TlsServerContext* tls_server = nullptr;

    // Per-shard access log ring. Set by Shard before run(). Null = no logging.
    AccessLogRing* access_log = nullptr;
    SourceLiveAccessLogProducer* live_access_log = nullptr;

    // Per-shard traffic capture ring. Use set_capture() to change.
    struct CaptureRing* capture_ring = nullptr;
    static constexpr u32 kCaptureSliceSize = 8192;  // must match CaptureEntry::kMaxHeaderLen
    MappedArray<CaptureSlice> capture_region_;

    core::Expected<void, Error> init_slot_storage(u32 capacity, u32 id = 0) {
        if (!validate_connection_capacity(capacity))
            return core::make_unexpected(Error::make(EINVAL, Error::Source::Mmap));
        if (connection_capacity != 0)
            return connection_capacity == capacity
                       ? core::Expected<void, Error>{}
                       : core::make_unexpected(Error::make(EINVAL, Error::Source::Mmap));
        auto c = conns.init(capacity);
        if (!c) return core::make_unexpected(c.error());
        auto f = free_stack.init(capacity);
        if (!f) {
            conns.destroy();
            return core::make_unexpected(f.error());
        }
        auto p = pending_free.init(capacity);
        if (!p) {
            free_stack.destroy();
            conns.destroy();
            return core::make_unexpected(p.error());
        }
        auto g = conn_generations.init(capacity);
        if (!g) {
            pending_free.destroy();
            free_stack.destroy();
            conns.destroy();
            return core::make_unexpected(g.error());
        }
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < capacity; ++i) {
            conns.data()[i.index()].reset();
            conns.data()[i.index()].id = i.to<unsigned>();
            conns.data()[i.index()].shard_id = bounded_remainder<256>(id).to<u8>();
            free_stack.data()[i.index()] = checked_connection_slot(i.to<unsigned>(), capacity);
            pending_free.data()[i.index()] = range_constant<0>();
        }
        free_top = capacity;
        handler_retired_count = {};
        pending_free_count = 0;
        connection_capacity = capacity;
        return {};
    }

    void destroy_slot_storage() {
        connection_capacity = 0;
        pending_free_count = 0;
        free_top = 0;
        handler_retired_count = {};
        conn_generations.destroy();
        pending_free.destroy();
        free_stack.destroy();
        conns.destroy();
    }

    // Per-shard metrics. Set by Shard before run(). Null = no metrics.
    ShardMetrics* metrics = nullptr;

    // Per-shard control plane pointers. Set by Shard::init(), read by
    // poll_command() / epoch_enter() / epoch_leave() on the shard thread.
    // Null = no control plane (standalone EventLoop in tests).
    PinnedConfigSlot* config_ptr = nullptr;
    ShardControlBlock* control = nullptr;
    ShardEpoch* epoch = nullptr;
    OpaqueJitCode** jit_code_ptr = nullptr;

    core::Expected<void, Error> init(u32 id,
                                     i32 lfd,
                                     u32 pool_prealloc = 0,
                                     u32 capacity = kDefaultConnectionCapacity) {
        if (connection_capacity != 0)
            return core::make_unexpected(Error::make(EINVAL, Error::Source::Mmap));
        auto slots = init_slot_storage(capacity, id);
        if (!slots) return core::make_unexpected(slots.error());
        shard_id = id;
        listen_fd = lfd;
        this->listener_context = {};
        running_.store(true, std::memory_order_relaxed);
        draining_.store(false, std::memory_order_relaxed);
        drain_start_.store(0, std::memory_order_relaxed);
        drain_period_.store(0, std::memory_order_relaxed);
        keepalive_timeout = kDefaultKeepaliveTimeout;
        upstream_timeout = kDefaultUpstreamTimeout;
        live_access_log = nullptr;
        capture_ring = nullptr;
        capture_region_.destroy();
        config_ptr = nullptr;
        control = nullptr;
        epoch = nullptr;
        jit_code_ptr = nullptr;
        deferred_accept_count = 0;
        timer.init();
        // Reserve six ordinary slices and one complete bounded response chain
        // per admitted connection. Storage remains lazy and shared by the shard.
        auto pooled = pool.init(SlicePool::capacity_for_connections(connection_capacity),
                                pool_prealloc,
                                SlicePool::kMaxCachedSlices,
                                SlicePool::bulk_capacity_for_connections(connection_capacity));
        if (!pooled) {
            destroy_slot_storage();
            return core::make_unexpected(pooled.error());
        }
        auto be = [&]() {
            if constexpr (requires { backend.init(id, lfd, connection_capacity); })
                return backend.init(id, lfd, connection_capacity);
            else
                return backend.init(id, lfd);
        }();
        if (!be) {
            pool.destroy();
            destroy_slot_storage();
            return core::make_unexpected(be.error());
        }
        return {};
    }

    void run() {
        // Crypto scratch and thread-local crypto state are warmed on their
        // execution shard, before any accept. A failed row stays fail-closed.
        if (const RouteConfig* cfg = pinned_config_ptr(config_ptr)) {
            cfg->activate_rs256(shard_id);
            cfg->activate_es256(shard_id);
        }
        backend.add_accept();
        IoEvent events[kMaxEventsPerWait];

        while (is_running()) {
            u32 n = backend.wait(events, kMaxEventsPerWait, conns, connection_capacity);
            for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < n; ++i) {
                dispatch(events[i.index()]);
            }
            // Async backend: reclaim closed slots whose CQEs have all been
            // harvested. Runs AFTER dispatch so stale CQEs decrement
            // pending_ops before we check. Then retry any deferred accepts.
            if constexpr (Backend::kAsyncIo) {
                reclaim_pending();
                retry_deferred_accepts();
            }
            poll_command();
            // Close listen fd after dispatching the current batch so any
            // already-queued accepts (epoll backlog) get a proper response
            // with Connection: close, rather than being dropped/reset.
            // Idempotent — only effective on the first drain iteration.
            if (draining_.load(std::memory_order_acquire)) {
                close_listen();
                u64 start = drain_start_.load(std::memory_order_relaxed);
                i64 period = drain_period_.load(std::memory_order_relaxed);
                if (active_count() == 0) {
                    running_.store(false, std::memory_order_relaxed);
                } else {
                    u64 deadline = start;
                    if (!try_add_to(&deadline, range_int{period}.max(range_constant<0>()).to_u64()))
                        deadline = UINT64_MAX;
                    if (monotonic_secs() < deadline) continue;
                    force_close_all();
                    running_.store(false, std::memory_order_relaxed);
                }
            }
        }
        if (const RouteConfig* cfg = pinned_config_ptr(config_ptr)) cfg->cancel_jwks(shard_id);
    }

    void stop() { running_.store(false, std::memory_order_release); }
    bool is_running() const { return running_.load(std::memory_order_acquire); }
    bool is_draining() const { return draining_.load(std::memory_order_acquire); }

    // Poll the per-shard control block between dispatch batches.
    void poll_command() {
        if (const RouteConfig* cur = pinned_config_ptr(config_ptr)) cur->refresh_jwks(shard_id);
        if (!control) return;
        control->adopt_consumers();
        control->acknowledge_tls_barrier();
        control->acknowledge_endpoint_barrier();
        // Single atomic exchange per slot: read + clear in one op.
        // nullptr = no update; non-null = apply.
        auto* cfg = control->pending_config.exchange(nullptr, std::memory_order_acq_rel);
        u64 tracked_ticket = 0;
        if (!cfg) cfg = control->claim_tracked(&tracked_ticket);
        // A prepared worker is published before its requiring config. Acquire
        // config FIRST, then service, so config adoption cannot outrun binding.
        if (auto* passwords =
                control->pending_password_gateway.exchange(nullptr, std::memory_order_acq_rel))
            this->password_gateway = passwords;
        if (cfg && config_ptr) {
            const RouteConfig* prev = config_ptr->config_ptr();
            if (prev && prev != cfg) prev->cancel_jwks(shard_id);
            cfg->activate_rs256(shard_id);
            cfg->activate_es256(shard_id);
            config_ptr->set_borrowed(cfg);
        }

        if (tracked_ticket) control->finish_tracked(tracked_ticket, cfg && config_ptr);
        auto* jit = control->pending_jit.exchange(nullptr, std::memory_order_acq_rel);
        if (jit && jit_code_ptr) *jit_code_ptr = jit;

        auto* cap = control->pending_capture.exchange(nullptr, std::memory_order_acq_rel);
        if (cap && !this->set_capture(cap == kCaptureDisable ? nullptr : cap))
            control->pending_capture.store(cap, std::memory_order_release);
    }

    // RCU monotonic epoch. Both enter and leave increment, so the control
    // plane can snapshot before a swap and wait for advancement.
    // Zero-cost when epoch pointer is null (no control plane wired).
    void epoch_enter() {
        if (epoch) {
            const u64 next =
                wrap_seq<GenerationSeqTag>(epoch->epoch.load(std::memory_order_relaxed))
                    .next()
                    .raw();
            epoch->epoch.store(next, std::memory_order_release);
        }
    }
    void epoch_leave() {
        if (epoch) {
            const u64 next =
                wrap_seq<GenerationSeqTag>(epoch->epoch.load(std::memory_order_relaxed))
                    .next()
                    .raw();
            epoch->epoch.store(next, std::memory_order_release);
        }
    }

    void shutdown() {
        if constexpr (Backend::kAsyncIo) reclaim_pending();
        backend.shutdown();
        pool.destroy();
        capture_region_.destroy();
        destroy_slot_storage();
    }

private:
    // Build the snapshot from the same live slot that the proof identifies.
    [[nodiscard]] QuiescentProof prove_slot_quiescent(ConnectionSlotIndex slot) const {
        const auto cid = slot.template to<decltype(Connection::id)>();
        const Connection& c = conns[cid];
        FlightQuiescenceInput input{};
        input.pending_ops = range_int{c.pending_ops}.value();
        input.send_slice_borrowed = c.slice_sends.pending();
        input.response_read_timer_neutral = c.response_read_timer_owner_is_neutral();
        input.deadline_send_close_has_owned = c.response_read_deadline_send_close_target_owned ||
                                              c.response_read_deadline_send_close_cancel_owned;
        input.flight_accounting_quarantined = c.flight_accounting_quarantined;
        return FlightLedger::try_prove_quiescent(slot.value(), input);
    }

    // Only the proof selects both the buffers to release and the slot to recycle.
    void finalize_quiescent_slot(bool gen_exhausted,
                                 bool reset_slot,
                                 RUT_CONSUME_PARAM QuiescentProof&& proof) {
        const i64 proven_slot = proof.consume();
        const auto slot = checked_connection_slot(proven_slot, connection_capacity);
        Connection& c = conns[slot.template to<decltype(Connection::id)>()];
        if (proven_slot != range_int{c.id}.value())
            RUT_TRAP("EventLoop::finalize_quiescent_slot proof/slot mismatch");
        c.ws_c2u_out.release(pool);
        c.ws_u2c_out.release(pool);
        if (c.recv_slice) {
            c.recv_slice.release(pool);
            c.recv_slice_capacity = 0;
        }
        c.send_slice.release(pool);
        c.upstream_recv_slice.release(pool);
        c.response_header_slice.release(pool);
        if (reset_slot) c.reset();
        const auto capacity = checked_connection_count(connection_capacity, connection_capacity);
        if (!c.flight_accounting_quarantined && !gen_exhausted)
            publish_reclaimed_connection_slot(free_stack.data(),
                                              &free_top,
                                              handler_retired_count,
                                              capacity,
                                              slot,
                                              range_int{c.handler_gen});
    }

public:
    // Reclaim a single slot from pending_free by conn_id. Frees slices,
    // pushes to free_stack, and removes from the pending_free array.
    // Called inline from dispatch() when a stale CQE completes reclamation,
    // so a later Accept in the same batch can reuse the slot immediately.
    void reclaim_slot(u32 cid) {
        const auto capacity = checked_connection_count(connection_capacity, connection_capacity);
        if (cid >= connection_capacity) return;
        QuiescentProof proof =
            prove_slot_quiescent(checked_connection_slot(cid, connection_capacity));
        if (!proof) return;
        bool was_pending = false;
        ConnectionSlotIndex pending_slot;
        const auto pending = checked_connection_count(pending_free_count, capacity.value());
        if (pending > 0) {
            const ConnectionSlotIndex last = pending.max(range_constant<1>()) - range_constant<1>();
            ConnectionSlotIndex position;
            do {
                auto& entry = pending_free.data()[position.index()];
                if (entry == cid) {
                    pending_slot = entry;
                    entry = pop_connection_slot(pending_free.data(), &pending_free_count, capacity);
                    was_pending = true;
                    break;
                }
            } while (position.try_set_at_most(position + range_constant<1>(), last));
        }
        if (!was_pending) {
            proof.dismiss();
            return;
        }
        finalize_quiescent_slot(conn_generations.exhausted(cid), false, proof.transfer());
    }

    // CQE-driven reclamation: only reclaim slots whose in-flight I/O has
    // fully completed and the precise response-read timer has no kernel owner.
    // Slots still waiting for either class remain in pending_free.
    void reclaim_pending() {
        const auto capacity = checked_connection_count(connection_capacity, connection_capacity);
        const auto pending = checked_connection_count(pending_free_count, capacity.value());
        if (pending == 0) return;
        const ConnectionSlotIndex last = pending.max(range_constant<1>()) - range_constant<1>();
        ConnectionSlotCount remaining;
        ConnectionSlotIndex position;
        do {
            const auto slot = pending_free.data()[position.index()];
            const auto cid = slot.template to<decltype(Connection::id)>();
            QuiescentProof proof = prove_slot_quiescent(slot);
            if (proof) {
                finalize_quiescent_slot(conn_generations.exhausted(cid), false, proof.transfer());
            } else {
                // At most one entry has been retained per earlier input slot.
                const ConnectionSlotIndex destination = remaining.min(position);
                pending_free.data()[destination.index()] = slot;
                remaining = destination + range_constant<1>();
            }
        } while (position.try_set_at_most(position + range_constant<1>(), last));
        pending_free_count = remaining.template to<decltype(pending_free_count)>();
    }

    // Begin graceful drain. New requests get Connection: close.
    // Idle connections are probabilistically closed on each timer tick.
    // After period_secs, force-close all remaining.
    //
    // Called from main thread. Relaxed stores for period/start, then
    // release store on draining_ — shard thread's acquire load on
    // draining_ guarantees it sees consistent period/start values.
    void drain(i64 period_secs) {
        // Negative durations have the same immediate-close meaning as zero.
        drain_period_.store(period_secs > 0 ? period_secs : 0, std::memory_order_relaxed);
        drain_start_.store(monotonic_secs(), std::memory_order_relaxed);
        draining_.store(true, std::memory_order_release);

        // Wake the shard thread if it's blocked in backend.wait().
        // timerfd_settime is async-signal-safe and thread-safe (POSIX).
        // Setting a 1ns expiry fires immediately, causing wait() to return
        // a Timeout event so the run loop can observe draining_ and close_listen().
#ifdef __linux__
        if (backend.timer_fd >= 0) {
            struct itimerspec wake = {};
            wake.it_value.tv_nsec = 1;    // fire immediately
            wake.it_interval.tv_sec = 1;  // preserve 1-second periodic tick
            timerfd_settime(backend.timer_fd, 0, &wake, nullptr);
        }
#else
        if constexpr (requires { backend.wake(); }) backend.wake();
#endif
    }

    // Lazy-allocate upstream recv buffer for proxy connections.
    // Only called when a connection starts proxying — non-proxy connections
    // never pay the cost. Returns false if SlicePool is exhausted.
    bool alloc_upstream_buf(ConnectionBase& c) {
        if (c.upstream_recv_slice) return true;  // already allocated
        SliceLease s = pool.alloc_lease();
        if (!s) return false;
        c.upstream_recv_slice.store_into_empty(s.transfer());
        c.upstream_recv_buf.bind(c.upstream_recv_slice.data(), SlicePool::kSliceSize);
        return true;
    }

    bool alloc_response_header_buf(ConnectionBase& c) {
        if (c.response_header_slice) return true;
        SliceLease s = pool.alloc_lease();
        if (!s) return false;
        c.response_header_slice.store_into_empty(s.transfer());
        c.response_header_buf.bind(c.response_header_slice.data(), SlicePool::kSliceSize);
        return true;
    }

    // WebSocket reassembly and output slices for both directions. All-or-nothing;
    // freed in free_conn_impl. Without this the legacy EventLoop's ws_arm_terminate would
    // hit the requires-guard's false branch and close a terminate tunnel at the 101.
    bool alloc_ws_terminate_bufs(ConnectionBase& c) { return c.alloc_ws_buffers(pool); }

    [[nodiscard]] SliceLease alloc_ws_handshake_slice() { return pool.alloc_lease(); }
    void free_ws_handshake_slice(RUT_CONSUME_PARAM SliceLease&& slice) { slice.release(pool); }

    // Clear upstream fd mapping (no-op for legacy template — epoll/iouring
    // concrete loops handle their own fd maps).
    void clear_upstream_fd(u32 /*conn_id*/) {}

    // Number of connections not yet fully reclaimed.
    // Includes pending_free slots: they're closed but still waiting for
    // CQEs, so drain must keep running until they're reclaimed too.
    u32 active_count() const {
        const auto capacity = checked_connection_count(connection_capacity, connection_capacity);
        const auto available = checked_connection_count(free_top, capacity.value());
        return active_connection_count(capacity, available, handler_retired_count)
            .template to<decltype(free_top)>();
    }

    // Allocatable Connection slots remaining (free_stack depth). Used by
    // start_health_probe to keep a reserve for real client accepts.
    u32 free_conn_slots() const { return free_top; }

    // --- CRTP implementations ---

    Connection* alloc_conn_impl() {
        const auto capacity = checked_connection_count(connection_capacity, connection_capacity);
        if (free_top == 0) return nullptr;
        // Allocate buffer slices from pool before committing the conn slot.
        SliceLease rs = pool.alloc_lease();
        if (!rs) return nullptr;  // pool exhausted — back-pressure
        SliceLease ss = pool.alloc_lease();
        if (!ss) {
            rs.release(pool);
            return nullptr;  // pool exhausted — back-pressure
        }
        decltype(Connection::id) id = 0;
        bool acquired = false;
        while (free_top != 0) {
            id = pop_connection_slot(free_stack.data(), &free_top, capacity)
                     .template to<decltype(Connection::id)>();
            if (conn_generations.acquire(id)) {
                acquired = true;
                break;
            }
        }
        if (!acquired) {
            ss.release(pool);
            rs.release(pool);
            return nullptr;
        }
        if constexpr (requires { backend.forget_fd_interest(id); }) backend.forget_fd_interest(id);
        conns[id].reset();
        conns[id].id = id;
        conns[id].shard_id = bounded_remainder<256>(shard_id).to<u8>();
        conns[id].listener_context = this->listener_context;
        conns[id].bind_request_receive_buffer(rs.transfer());
        conns[id].json_arena.backend.pool = &pool;
        conns[id].send_slice.store_into_empty(ss.transfer());
        conns[id].send_buf.bind(conns[id].send_slice.data(), SlicePool::kSliceSize);
        return &conns[id];
    }

    void free_conn_impl(Connection& c) {
        const auto capacity = checked_connection_count(connection_capacity, connection_capacity);
        if (c.id >= connection_capacity || &conns[c.id] != &c)
            RUT_TRAP("connection does not belong to this event loop");
        c.release_gauge_leases();
        c.req_path_canon = {};
        c.h1_routing_path.release(pool);
        c.json_arena.destroy();
        u32 cid = c.id;
        const bool gen_exhausted = conn_generations.release(cid);
        timer.remove(&c);
        // Handshake storage is CPU-only and never owned by a kernel operation.
        c.ws_handshake_slice.release(pool);
        c.ws_handshake_offers_len = 0;
        c.ws_handshake_phase = WsHandshakePhase::None;
        // WebSocket terminate reassembly slices are CPU-only scratch (never handed to a
        // kernel op), so reclaim them now regardless of the async deferred path below.
        c.free_ws_codecs(pool);
        c.ws_c2u_msg.release(pool);
        c.ws_u2c_msg.release(pool);
        if constexpr (Backend::kAsyncIo) {
            // Async backend (io_uring): reclaim immediately only when
            // FlightLedger proves every ordinary op and independent kernel
            // owner has drained.
            QuiescentProof proof =
                prove_slot_quiescent(checked_connection_slot(cid, connection_capacity));
            if (proof) {
                finalize_quiescent_slot(gen_exhausted, true, proof.transfer());
                return;
            }
            // Kernel ownership remains: defer until its CQEs drain.
            const SliceSlot ws_c2u_out = c.ws_c2u_out;
            const SliceSlot ws_u2c_out = c.ws_u2c_out;
            const auto rs = c.recv_slice;
            const SliceSlot ss = c.send_slice;
            const auto us = c.upstream_recv_slice;
            const SliceSlot hs = c.response_header_slice;
            u32 ops = c.pending_ops;
            const bool send_owned = c.send_armed;
            const bool send_cancel_owned = c.response_read_deadline_send_close_cancel_owned;
            c.reset();
            c.send_armed = send_owned;
            c.response_read_deadline_send_close_cancel_owned = send_cancel_owned;
            conns[cid].id = cid;
            conns[cid].ws_c2u_out = ws_c2u_out;
            conns[cid].ws_u2c_out = ws_u2c_out;
            conns[cid].recv_slice.restore(rs);
            conns[cid].recv_slice_capacity = !rs.empty() ? SlicePool::kSliceSize : 0;
            conns[cid].send_slice = ss;
            conns[cid].upstream_recv_slice.restore(us);
            conns[cid].response_header_slice = hs;
            FlightLedger::record_submission(conns[cid], ops);
            append_connection_slot(pending_free.data(),
                                   &pending_free_count,
                                   capacity,
                                   checked_connection_slot(cid, connection_capacity));
        } else {
            // Sync backend (epoll): kernel is done with buffers when
            // read/write returns. Return slices to pool immediately.
            c.ws_c2u_out.release(pool);
            c.ws_u2c_out.release(pool);
            c.recv_slice.release(pool);
            c.send_slice.release(pool);
            c.upstream_recv_slice.release(pool);
            c.response_header_slice.release(pool);
            c.reset();
            if (!gen_exhausted)
                publish_reclaimed_connection_slot(free_stack.data(),
                                                  &free_top,
                                                  handler_retired_count,
                                                  capacity,
                                                  checked_connection_slot(cid, connection_capacity),
                                                  range_int{c.handler_gen});
        }
    }

    bool submit_recv_impl(Connection& c) {
        if constexpr (Backend::kAsyncIo) {
            // Multishot recv stays armed across keep-alive cycles.
            // Skip re-submit to avoid inflating pending_ops.
            if (c.recv_armed) return true;
        }
        if (backend.add_recv(c.fd, c.id)) {
            if constexpr (Backend::kAsyncIo) {
                FlightLedger::record_submission(c);
                c.recv_armed = true;
            }
            return true;
        }
        return false;
    }
    [[nodiscard]] bool submit_send_impl(Connection& c, const u8* buf RUT_ASYNC_RETAINED, i64 len) {
        if constexpr (requires(Backend& be, Connection& conn, const u8* ptr, u32 n) {
                          be.add_send_tls(conn, ptr, n);
                      }) {
            if (c.tls_active) {
                if (backend.add_send_tls(c, buf, len)) return true;
            }
        }
        if (backend.add_send(c.fd, c.id, buf, len)) {
            if constexpr (Backend::kAsyncIo) {
                FlightLedger::record_submission(c);
                c.send_armed = true;
            }
            return true;
        }
        return false;
    }
    bool submit_connect_impl(Connection& c, const void* addr, u32 addr_len) {
        const bool submitted = [&] {
            if constexpr (requires {
                              backend.add_connect(
                                  c.upstream_fd, c.id, addr, addr_len, c.upstream_episode);
                          }) {
                return backend.add_connect(c.upstream_fd, c.id, addr, addr_len, c.upstream_episode);
            } else {
                return backend.add_connect(c.upstream_fd, c.id, addr, addr_len);
            }
        }();
        if (submitted) {
            if constexpr (Backend::kAsyncIo) FlightLedger::record_submission(c);
            return true;
        }
        return false;
    }
    [[nodiscard]] bool submit_send_upstream_impl(Connection& c,
                                                 const u8* buf RUT_ASYNC_RETAINED,
                                                 i64 len) {
        const bool submitted = [&] {
            if constexpr (requires {
                              backend.add_send_upstream(
                                  c.upstream_fd, c.id, buf, len, c.upstream_episode);
                          }) {
                return backend.add_send_upstream(c.upstream_fd, c.id, buf, len, c.upstream_episode);
            } else {
                return backend.add_send_upstream(c.upstream_fd, c.id, buf, len);
            }
        }();
        if (submitted) {
            if constexpr (Backend::kAsyncIo) {
                FlightLedger::record_submission(c);
                c.upstream_send_armed = true;
            }
            return true;
        }
        return false;
    }
    void pause_upstream_recv_impl(Connection& c) {
        if constexpr (requires {
                          backend.pause_upstream_recv(c.upstream_fd, c.id, c.upstream_episode);
                      }) {
            backend.pause_upstream_recv(c.upstream_fd, c.id, c.upstream_episode);
        } else if constexpr (requires { backend.pause_upstream_recv(c.id); }) {
            backend.pause_upstream_recv(c.id);
        }
        if constexpr (Backend::kAsyncIo) c.upstream_recv_armed = false;
    }
    bool submit_recv_upstream_impl(Connection& c) {
        if constexpr (Backend::kAsyncIo) {
            if (c.upstream_recv_armed) return true;
        }
        const bool submitted = [&] {
            if constexpr (requires {
                              backend.add_recv_upstream(c.upstream_fd, c.id, c.upstream_episode);
                          }) {
                return backend.add_recv_upstream(c.upstream_fd, c.id, c.upstream_episode);
            } else {
                return backend.add_recv_upstream(c.upstream_fd, c.id);
            }
        }();
        if (submitted) {
            if constexpr (Backend::kAsyncIo) {
                FlightLedger::record_submission(c);
                c.upstream_recv_armed = true;
            }
            return true;
        }
        return false;
    }

    void close_conn_impl(Connection& c) {
        // If a request was in flight (epoch_enter called), leave the epoch
        // before closing. This covers timer wheel timeouts, force_close_all
        // during drain, and any other path that bypasses normal callbacks.
        // epoch_held covers a suspended HTTP/2 async (wait/proxy) stream, which
        // pins the epoch without an h1-style req_start_us.
        if (c.req_start_us != 0 || c.epoch_held) epoch_leave();
        c.epoch_held = false;
        // Release any held upstream concurrency slot (catch-all; idempotent via
        // the held flag).
        if (c.upstream_slot_held) {
            upstream_release(c.upstream_slot_uid);
            c.upstream_slot_held = false;
        }
        if constexpr (Backend::kAsyncIo) {
            // Only cancel ordinary pending_ops here. A response-read timer has
            // separate ownership and independently blocks slot reuse.
            // Add cancel count to pending_ops so the slot isn't reclaimed
            // until all cancel CQEs have been processed.
            if (c.pending_ops > 0) {
                const u32 cancelled = [&] {
                    if constexpr (requires {
                                      backend.cancel(c.fd,
                                                     c.id,
                                                     c.recv_armed,
                                                     c.send_armed,
                                                     c.upstream_recv_armed,
                                                     c.upstream_send_armed,
                                                     c.upstream_fd >= 0,
                                                     c.upstream_episode);
                                  }) {
                        return backend.cancel(c.fd,
                                              c.id,
                                              c.recv_armed,
                                              c.send_armed,
                                              c.upstream_recv_armed,
                                              c.upstream_send_armed,
                                              c.upstream_fd >= 0,
                                              c.upstream_episode);
                    } else {
                        return backend.cancel(c.fd,
                                              c.id,
                                              c.recv_armed,
                                              c.send_armed,
                                              c.upstream_recv_armed,
                                              c.upstream_send_armed,
                                              c.upstream_fd >= 0);
                    }
                }();
                // An aggregate cancellation count identifies the send only when
                // it was the sole outstanding target on this untagged backend.
                if (cancelled == 1 && c.pending_ops == 1 && c.send_armed)
                    c.response_read_deadline_send_close_cancel_owned = true;
                FlightLedger::record_submission(c, cancelled);
            }
        }
        if (c.fd >= 0) {
            ::close(c.fd);
            c.fd = -1;
        }
        if (c.tls_active && c.tls) {
            destroy_tls_session(c.tls);
            c.tls = nullptr;
            c.tls_active = false;
            c.tls_handshake_complete = false;
        }
        if (c.upstream_fd >= 0) {
            ::close(c.upstream_fd);
            c.upstream_fd = -1;
        }
        if (metrics) {
            // If a request was in flight (started but not completed),
            // decrement requests_active to avoid a permanent leak.
            if (c.req_start_us != 0) metrics->on_request_inactive();
            if (c.metrics_client()) metrics->on_close();
        }
        this->free_conn(c);
    }

    // --- Dispatch ---

    void dispatch(const IoEvent& ev) {
        switch (ev.type) {
            case IoEventType::Accept:
                // During drain: still accept queued connections so they get a
                // proper response with Connection: close, rather than a TCP RST.
                // on_accept() sets keep_alive=false when draining_ is true.
                on_accept(ev);
                break;
            case IoEventType::Timeout: {
                // ev.result carries timerfd tick count — may be >1 if loop stalled.
                // Advance timer wheel once per accumulated tick to avoid skipping expirations.
                i32 ticks = ev.result > 0 ? ev.result : 1;
                const auto max_ticks = range_constant<TimerWheel::kSlots>().to<decltype(ticks)>();
                if (ticks > max_ticks) ticks = max_ticks;  // clamp to wheel size
                for (::safecpp::range_int<0, INT32_MAX + 1LL> t; t < ticks; ++t) {
                    timer.advance([this](Connection* c) {
#if RUT_ENABLE_WEBSOCKET
                        if (ws_handle_timer_tick(this, *c)) return;
#endif
                        if (c->state == ConnState::Proxying && !c->proxy_resp_started) {
                            respond_upstream_timeout(this, *c);  // upstream stalled → 504
                        } else if (c->throttle_paused) {
                            throttle_resume(this, *c);  // @throttle: resume next window
                        } else {
                            this->close_conn(*c);
                        }
                    });
                }

                // During drain: probabilistically close idle connections.
                // ReadingHeader = waiting for next request on keep-alive (effectively idle).
                if (draining_.load(std::memory_order_acquire)) {
                    u64 start = drain_start_.load(std::memory_order_relaxed);
                    i64 period = drain_period_.load(std::memory_order_relaxed);
                    u64 now = monotonic_secs();
                    for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < connection_capacity;
                         ++i) {
                        if (conns.data()[i.index()].fd >= 0 &&
                            conns.data()[i.index()].state == ConnState::ReadingHeader &&
                            should_drain_close(i.to<unsigned>(), start, now, period)) {
                            this->close_conn(conns.data()[i.index()]);
                        }
                    }
                }
                break;
            }
            case IoEventType::Recv:
            case IoEventType::Send:
            case IoEventType::UpstreamConnect:
            case IoEventType::UpstreamRecv:
            case IoEventType::UpstreamSend:
            case IoEventType::HandlerTimer:
                if (ev.conn_id < connection_capacity) {
                    auto& conn = conns[ev.conn_id];
                    const bool stale_tagged_upstream =
                        io_event_is_tagged_stale(ev, conn.upstream_episode);
                    if constexpr (Backend::kAsyncIo) {
                        // Decrement pending_ops only on the final CQE for this op.
                        // Multishot recv (IORING_RECV_MULTISHOT) sets ev.more on
                        // intermediate CQEs — the SQE stays armed, so the op is
                        // still in-flight and must not be counted as complete.
                        if (!ev.more) {
                            CompletionDispatch flight(ev);
                            if (conn.pending_ops > 0 &&
                                !FlightLedger::consume_completion(conn, flight.claim(conn)))
                                break;
                            // Multishot recv ended — clear the armed flag using
                            // event type (not state) to distinguish client vs upstream.
                            if (ev.type == IoEventType::Recv) conn.recv_armed = false;
                            if (ev.type == IoEventType::UpstreamSend && !stale_tagged_upstream)
                                conn.upstream_send_armed = false;
                            if (ev.type == IoEventType::UpstreamRecv && !stale_tagged_upstream)
                                conn.upstream_recv_armed = false;
                        }
                    }
                    if (!stale_tagged_upstream &&
                        (conn.on_recv || conn.on_send || conn.on_upstream_recv ||
                         conn.on_upstream_send)) {
                        // See EpollEventLoop: don't let stray events bump a
                        // @throttle-paused connection's byte-rate-window timer back
                        // to the keepalive timeout.
                        if (!conn.throttle_paused && !conn.ws_shutdown_deadline_armed)
                            timer.refresh(&conn,
                                          conn.state == ConnState::Proxying ? upstream_timeout
                                                                            : keepalive_timeout);
                        this->dispatch_event(conn, ev);
                    } else if constexpr (Backend::kAsyncIo) {
                        // Stale CQE for a closed connection. If all ops are now
                        // complete, reclaim the slot immediately so a later Accept
                        // in the same batch can reuse it (avoids dropping connections
                        // at saturation).
                        if (conn.pending_ops == 0) {
                            reclaim_slot(ev.conn_id);
                        }
                    }
                }
                break;
            case IoEventType::RelayRead:
            case IoEventType::RelayWrite:
                // Concrete proactors own relay poll retirement.  Keep these
                // out of the legacy upstream accounting path.
                break;
            case IoEventType::ResponseReadTimer:
                if (ev.conn_id < connection_capacity &&
                    valid_response_read_timer_transport_event(ev)) {
                    auto& conn = conns[ev.conn_id];
                    if (conn.consume_response_read_timer_completion(ev.non_upstream_generation) &&
                        conn.response_read_timer_owner_is_neutral())
                        reclaim_pending();
                }
                break;
            case IoEventType::L4Ready:
            case IoEventType::L4Cancel:
            case IoEventType::Count:
                break;
        }
    }

    // Legacy EventLoop<Backend> predates the JIT-yield primitive; it lacks
    // the HandlerTimer dispatch path that EpollEventLoop / IoUringEventLoop
    // implement. Returning false from schedule_yield_timer makes
    // handle_jit_outcome::TimerYield respond 500 instead of hanging.
    // Remove this stub if/when the legacy loop gains real yield support.
    [[nodiscard]] bool schedule_yield_timer(Connection& /*conn*/, u32 /*ms*/) { return false; }

private:
    using Self = EventLoop<Backend>;

    void on_accept(const IoEvent& ev) {
        if (ev.result < 0) return;
        i32 fd = ev.result;
        u32 peer_addr = 0;
        u16 peer_port = 0;
        struct sockaddr_in peer = {};
        socklen_t peer_len = sizeof(peer);
        if (::getpeername(fd, reinterpret_cast<struct sockaddr*>(&peer), &peer_len) == 0 &&
            peer.sin_family == AF_INET) {
            peer_addr = peer.sin_addr.s_addr;
            peer_port = ntohs(peer.sin_port);
        }
        Connection* c = this->alloc_conn();
        if (!c) {
            if constexpr (Backend::kAsyncIo) {
                // Try reclaiming slots from stale CQEs earlier in this batch.
                reclaim_pending();
                c = this->alloc_conn();
                if (!c) {
                    // Still no slot — a later CQE in this batch may free one.
                    // Defer the accept fd and retry after the batch finishes.
                    if (deferred_accept_count < kMaxDeferredAccepts) {
                        deferred_accepts[deferred_accept_count] = fd;
                        deferred_accept_addrs[deferred_accept_count] = peer_addr;
                        deferred_accept_ports[deferred_accept_count] = peer_port;
                        if (!try_add_to(&deferred_accept_count, 1u))
                            RUT_TRAP("deferred accept count exceeds its storage");
                    } else {
                        ::close(fd);
                    }
                    return;
                }
            } else {
                ::close(fd);
                return;
            }
        }
        c->fd = fd;
        c->peer_addr = peer_addr;
        c->peer_port = peer_port;
        if (tls_server) {
            auto tls_result = create_tls_server_ssl(tls_server, fd);
            if (!tls_result) {
                ::close(fd);
                this->free_conn(*c);
                return;
            }
            c->tls_active = true;
            c->tls_handshake_complete = false;
            c->tls = tls_result.value();
        }
        c->state = ConnState::ReadingHeader;
        // During drain: mark new connections for close after first response.
        c->keep_alive = !draining_.load(std::memory_order_relaxed);
        c->on_recv = &on_header_received<Self>;
        timer.add(c, keepalive_timeout);
        if (metrics) metrics->on_accept();
        this->submit_recv(*c);
    }

    // Retry accepts that were deferred because no slot was available
    // during the dispatch batch. Now that reclaim_pending() has run,
    // slots may have become available.
    void retry_deferred_accepts() {
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < deferred_accept_count; ++i) {
            auto fd = deferred_accepts[i.index()];
            Connection* c = this->alloc_conn();
            if (!c) {
                ::close(fd);
                continue;
            }
            c->fd = fd;
            c->peer_addr = deferred_accept_addrs[i.index()];
            c->peer_port = deferred_accept_ports[i.index()];
            if (tls_server) {
                auto tls_result = create_tls_server_ssl(tls_server, fd);
                if (!tls_result) {
                    ::close(fd);
                    c->fd = -1;
                    this->free_conn(*c);
                    continue;
                }
                c->tls_active = true;
                c->tls_handshake_complete = false;
                c->tls = tls_result.value();
            }
            c->state = ConnState::ReadingHeader;
            c->keep_alive = !draining_.load(std::memory_order_relaxed);
            c->on_recv = &on_header_received<Self>;
            timer.add(c, keepalive_timeout);
            if (metrics) metrics->on_accept();
            this->submit_recv(*c);
        }
        deferred_accept_count = 0;
    }

    // Stop accepting new connections: cancel the backend's accept request
    // (required for io_uring multishot) then close the listen socket.
    void close_listen() {
        if (listen_fd >= 0) {
            backend.cancel_accept();
            ::close(listen_fd);
            listen_fd = -1;
        }
    }

    // Force-close all active connections (drain deadline exceeded).
    void force_close_all() {
        for (::safecpp::range_int<0, UINT32_MAX + 1LL> i; i < connection_capacity; ++i) {
            if (conns.data()[i.index()].fd >= 0) {
                this->close_conn(conns.data()[i.index()]);
            }
        }
    }
};

}  // namespace rut
