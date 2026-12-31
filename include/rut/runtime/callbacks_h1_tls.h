#pragma once

#include "rut/common/range_int.h"
#include "rut/runtime/callbacks.h"
#include "rut/runtime/connection_capacity.h"
#include "rut/runtime/h1_tls_upstream.h"
#include "rut/runtime/route_table.h"
#include "rut/runtime/slice_pool.h"
#include "rut/runtime/tls_iouring.h"
#include "rut/runtime/upstream_pool.h"
#include "safecpp/checked_index_range.h"

#include <errno.h>
#include <openssl/ssl.h>
#include <poll.h>
#include <sys/socket.h>

namespace rut {

template <typename Loop>
void h1_tls_read(void*, Connection&, IoEvent);
template <typename Loop>
void h1_tls_sent(void*, Connection&, IoEvent);

// The idle slot owns a connection handle, never a detached fd or borrowed view.
// A clean socket probe is deliberately repeated when the handle is borrowed.
template <typename Loop>
[[nodiscard]] bool h1_tls_idle_child_clean(Loop* loop, Connection& child, ConnHandle handle) {
    auto* state = h1_tls_transport_state(child);
    if (!state || state->transport_handle != handle ||
        h1_tls_conn_handle_of(loop, child) != handle || !state->ready || state->eof ||
        state->socket_timeout || state->local_setup_failure || state->receiving || state->driving ||
        child.fd < 0 || !child.tls_active || child.recv_buf.len() != 0 ||
        child.tls_in_buf.len() != 0 || child.tls_out_buf.len() != 0 || child.tls_out_inflight ||
        !child.tls_single_shot_send_owner_is_neutral() || !child.tls_raw_send_owner_is_neutral() ||
        child.on_send || child.tls_pending_on_send || child.pending_ops != 0 || child.recv_armed ||
        child.send_armed || child.recv_pause_cancel_pending || child.recv_close_cancel_owned ||
        child.recv_pause_target_inflight || child.recv_pause_rearm_pending ||
        child.recv_terminal_harvested || child.upstream_recv_armed || child.upstream_send_armed ||
        child.upstream_recv_pause_cancel_pending || child.upstream_recv_pause_rearm_pending ||
        child.upstream_recv_cancel_inflight || child.upstream_recv_terminal_stale ||
        child.upstream_recv_close_quarantine || child.upstream_episode_quarantined ||
        child.upstream_retirement_active || child.upstream_close_target_owned ||
        child.upstream_close_cancel_owned || child.upstream_close_pause_cancel_owned)
        return false;
    SSL* ssl = child.tls_engine.ssl ? child.tls_engine.ssl : child.tls;
    if (!ssl || SSL_pending(ssl) || SSL_has_pending(ssl) || SSL_get_shutdown(ssl) ||
        BIO_ctrl_pending(SSL_get_rbio(ssl)) || BIO_ctrl_pending(SSL_get_wbio(ssl)))
        return false;
    if constexpr (requires(decltype(child.id)* interest_slot) {
                      loop->backend.send_state[child.id].remaining;
                      !loop->backend.quiesce_recv(child.id, false, 0);
                      !loop->backend.fd_interest_slot(child.id, IoEventType::Recv, interest_slot);
                      loop->backend.fd_interest[*interest_slot].events;
                      decltype(loop->backend)::kPendingCap;
                      loop->backend.pending_count;
                      loop->backend.pending_completions;
                  }) {
        if (loop->backend.send_state[child.id].remaining != 0 ||
            !loop->backend.quiesce_recv(child.id, false, 0))
            return false;
        decltype(child.id) interest_slot = 0;
        if (!loop->backend.fd_interest_slot(child.id, IoEventType::Recv, &interest_slot) ||
            loop->backend.fd_interest[interest_slot].events != 0)
            return false;
        checked_index_range<decltype(loop->backend)::kPendingCap> pending;
        if (!decltype(pending)::try_make(loop->backend.pending_count, &pending)) return false;
        for (const auto i : pending)
            if (i.at(loop->backend.pending_completions).conn_id == child.id) return false;
    } else if constexpr (requires {
                             loop->recv_rearm_count;
                             loop->submit_tls_ciphertext_send(
                                 child, child.send_buf.data(), child.send_buf.len());
                         }) {
        if (loop->recv_rearm_count != 0) return false;
    } else {
        return false;
    }
    pollfd probe{child.fd, POLLIN, 0};
    if (poll(&probe, 1, 0) != 0) return false;
    char byte;
    const auto result = recv(child.fd, &byte, 1, MSG_PEEK | MSG_DONTWAIT);
    return result < 0 && (errno == EAGAIN || errno == EWOULDBLOCK);
}

template <typename Loop>
[[nodiscard]] bool h1_tls_reuse_request_allowed(Loop* loop, const Connection& owner) {
    if constexpr (!requires {
                      loop->h1_tls_reuse_enabled;
                      loop->upstream;
                      loop->config_ptr;
                  }) {
        return false;
    } else {
        const auto* cfg = owner.request_config.config_ptr();
        if (!loop->h1_tls_reuse_enabled || loop->is_draining() || !loop->upstream ||
            loop->upstream->endpoint_capacity == 0 || loop->upstream->max_requests < 0 ||
            loop->upstream->max_requests == 1 || !cfg ||
            cfg != pinned_config_ptr(loop->config_ptr) ||
            owner.upstream_idx >= cfg->upstream_count || owner.tls_active ||
            owner.protocol != ConnProtocol::Http11 || !owner.h2.empty() || owner.is_health_probe ||
            owner.is_ws_tunnel || owner.is_ws_terminate_route || owner.req_wants_upgrade ||
            owner.req_malformed ||
            owner.req_http_version != std::to_underlying(HttpVersion::Http11) ||
            owner.req_method != std::to_underlying(LogHttpMethod::Get) ||
            owner.req_body_mode != BodyMode::None || owner.req_body_remaining != 0 ||
            owner.req_content_length != 0 || owner.request_body_incomplete() ||
            owner.request_policy_id != 0 || owner.response_policy_id != 0 ||
            owner.failure_policy_suppress_body ||
            owner.response_read_deadline_state != ResponseReadDeadlineState::None ||
            owner.connect_retry_pending || owner.dynamic_endpoint_addr_len != 0 ||
            owner.dynamic_endpoint_pinned())
            return false;
        const auto& target = cfg->upstreams[owner.upstream_idx];
        return !loop->upstream->disabled_upstreams[owner.upstream_idx] && target.tls.enabled &&
               !target.http2 && target.addr_count == 1 && target.dns_host[0] == 0 &&
               target.tls.cert[0] == 0 && target.tls.key[0] == 0 && target.failover_mask.empty() &&
               target.minimum_healthy_weight_percent == 0 && !target.hc_require_initial_success &&
               target.connect_timeout_seconds == 0 && target.response_header_timeout_seconds == 0 &&
               target.response_body_idle_timeout_seconds == 0 &&
               target.write_timeout_seconds == 0 && owner.upstream_backend_idx == 0;
    }
}

template <typename Loop>
[[nodiscard]] bool h1_tls_park(Loop* loop, Connection& owner, bool exact_buffer) {
    if constexpr (!requires {
                      loop->h1_tls_idle;
                      loop->free_conn_slots();
                  })
        return false;
    else {
        if (!h1_tls_reuse_request_allowed(loop, owner) || loop->h1_tls_idle.valid() ||
            loop->free_conn_slots() == 0 || owner.upstream_reused || !owner.keep_alive ||
            !owner.upstream_keep_alive || owner.upstream_abandoned || !exact_buffer ||
            owner.resp_status != 200 || owner.resp_body_mode != BodyMode::ContentLength ||
            owner.resp_body_remaining != 0 || owner.upstream_request_incomplete ||
            owner.upstream_connect_armed || owner.upstream_send_armed ||
            owner.upstream_recv_close_quarantine || owner.upstream_episode_quarantined ||
            owner.idle_return_fd >= 0)
            return false;
        const ConnHandle handle = owner.h1_tls_upstream;
        Connection* child = h1_tls_resolve_conn(loop, handle);
        auto* state = child ? h1_tls_transport_state(*child) : nullptr;
        if (!state || state->borrowed_once || !state->response_framing_valid ||
            state->owner_handle != h1_tls_conn_handle_of(loop, owner) ||
            state->owner_upstream_episode != owner.upstream_episode ||
            child->fd != owner.upstream_fd || !h1_tls_idle_child_clean(loop, *child, handle))
            return false;
        const u64 now = monotonic_us();
        if (!now || now == UINT64_MAX) return false;
        child->send_buf.reset();
        if (!child->uses_iouring_tls()) child->on_recv = nullptr;
        child->tls_pending_on_recv = nullptr;
        child->request_config = {};
        child->upstream_backend_idx = owner.upstream_backend_idx;
        state->owner_handle = ConnHandle::invalid();
        state->owner_upstream_episode = 0;
        state->parked_at_us = now;
        owner.h1_tls_upstream = ConnHandle::invalid();
        owner.upstream_fd = -1;
        loop->h1_tls_idle_borrowable = false;
        loop->h1_tls_idle = handle;
        return true;
    }
}

template <typename Loop>
[[nodiscard]] bool h1_tls_take(Loop* loop, Connection& owner) {
    if constexpr (!requires { loop->h1_tls_idle; })
        return false;
    else {
        if (!h1_tls_reuse_request_allowed(loop, owner) || !loop->h1_tls_idle_borrowable ||
            !loop->h1_tls_idle.valid())
            return false;
        const ConnHandle handle = loop->h1_tls_idle;
        loop->forget_h1_tls_idle(handle);
        Connection* child = h1_tls_resolve_conn(loop, handle);
        auto* state = child ? h1_tls_transport_state(*child) : nullptr;
        const u64 now = monotonic_us();
        if (!state || state->owner_handle.valid() || state->owner_upstream_episode != 0 ||
            child->upstream_idx != owner.upstream_idx ||
            child->upstream_backend_idx != owner.upstream_backend_idx ||
            h1_tls_idle_expired(now, state->parked_at_us) ||
            !h1_tls_idle_child_clean(loop, *child, handle)) {
            if (child) loop->close_conn(*child);
            return false;
        }
        const ConnHandle owner_handle = h1_tls_conn_handle_of(loop, owner);
        if (!owner_handle.valid()) {
            loop->close_conn(*child);
            return false;
        }
        state->response_framing_valid = false;
        state->borrowed_once = true;
        state->owner_handle = owner_handle;
        state->owner_upstream_episode = owner.upstream_episode;
        child->request_config = owner.request_config;
        owner.h1_tls_upstream = handle;
        owner.upstream_fd = child->fd;
        owner.upstream_completed_requests = 1;
        owner.reset_passive_health_observations();
        owner.upstream_reused = true;
        return true;
    }
}

template <typename Loop>
bool h1_tls_dispatch_owner_event(Loop* loop, Connection& owner, IoEvent ev) {
    ev.conn_id = owner.id;
    if (ev.type == IoEventType::UpstreamConnect || ev.type == IoEventType::UpstreamSend) {
        if (owner.on_upstream_send) {
            owner.on_upstream_send(loop, owner, ev);
            return true;
        }
    } else if (ev.type == IoEventType::UpstreamRecv && owner.on_upstream_recv) {
        owner.on_upstream_recv(loop, owner, ev);
        return true;
    }
    if (!owner.pending_handler_fn || !yield_kind_matches_event(owner.pending_yield_kind, ev.type))
        return ev.type == IoEventType::UpstreamRecv && owner.on_upstream_send
                   ? (owner.on_upstream_send(loop, owner, ev), true)
                   : false;
    if constexpr (requires { loop->disarm_yield_timer(owner); }) loop->disarm_yield_timer(owner);
    owner.resume_event_kind = yield_kind_from_event(ev.type);
    owner.resume_event_result = ev.result;
    resume_jit_handler<Loop>(loop, owner);
    return true;
}

template <typename Loop>
bool h1_tls_pause(Loop* loop, Connection& owner) {
    auto* transport_ptr = h1_tls_owner_transport(loop, owner);
    auto* state = transport_ptr ? h1_tls_transport_state(*transport_ptr) : nullptr;
    if (!state || state->transport_handle != owner.h1_tls_upstream) return false;
    state->receiving = false;
    auto& transport = *transport_ptr;
    if constexpr (requires {
                      loop->tls_setup(transport);
                      loop->h1_tls_reuse_enabled;
                  }) {
        if (loop->h1_tls_reuse_enabled && transport.tls_pending_on_recv == &h1_tls_read<Loop>)
            transport.tls_pending_on_recv = nullptr;
    }
    if constexpr (requires { loop->pause_recv(transport); })
        return loop->pause_recv(transport);
    else if constexpr (requires {
                           static_cast<bool>(loop->backend.quiesce_recv(transport.id, false, 0));
                       })
        return static_cast<bool>(loop->backend.quiesce_recv(transport.id, false, 0));
    else if constexpr (requires { loop->backend.quiesce_recv(transport.id, false, 0); }) {
        loop->backend.quiesce_recv(transport.id, false, 0);
        return true;
    } else if constexpr (requires { loop->backend.pause_recv(transport.id, true); }) {
        loop->backend.pause_recv(transport.id, true);
        return true;
    } else
        return false;
}

// Move the probe guard to the transport before either close path can free the
// owner. It remains with the transport until its kernel operations drain.
inline void h1_tls_transfer_probe_guard(Connection& owner, Connection& transport) {
    if (!owner.is_health_probe || owner.health_probe_guard_transferred) return;
    owner.health_probe_guard_transferred = true;
    transport.health_probe_guard_inherited = true;
    transport.upstream_idx = owner.upstream_idx;
    transport.upstream_backend_idx = owner.upstream_backend_idx;
}

template <typename Loop>
void h1_tls_detach(Loop* loop, Connection& owner) {
    const ConnHandle transport_handle = owner.h1_tls_upstream;
    if (!transport_handle.valid()) return;
    owner.h1_tls_upstream = ConnHandle::invalid();
    owner.upstream_fd = -1;
    auto* transport = h1_tls_resolve_conn(loop, transport_handle);
    if (!transport) return;
    if (auto* state = h1_tls_transport_state(*transport);
        state && state->transport_handle == transport_handle) {
        state->owner_handle = ConnHandle::invalid();
    }
    h1_tls_transfer_probe_guard(owner, *transport);
    if constexpr (requires { loop->close_conn(*transport); }) loop->close_conn(*transport);
}

template <typename Loop>
void h1_tls_closed(void* lp, Connection& transport) {
    auto* loop = static_cast<Loop*>(lp);
    auto* state = h1_tls_transport_state(transport);
    if (!state) return;
    const ConnHandle transport_handle = state->transport_handle;
    const ConnHandle owner_handle = state->owner_handle;
    if constexpr (requires { loop->forget_h1_tls_idle(transport_handle); })
        loop->forget_h1_tls_idle(transport_handle);
    Connection* owner = h1_tls_resolve_conn(loop, owner_handle);
    if (owner) h1_tls_transfer_probe_guard(*owner, transport);
    SSL* ssl = transport.tls_engine.ssl ? transport.tls_engine.ssl : transport.tls;
    range_int<0> shutdown_flags;
    constexpr u64 kReceivedShutdown = SSL_RECEIVED_SHUTDOWN;
    const bool clean = state->ready && ssl && shutdown_flags.try_set(SSL_get_shutdown(ssl)) &&
                       (shutdown_flags.to_u64() & kReceivedShutdown) != 0;
    const bool ready = state->ready;
    const bool local_setup_failure = state->local_setup_failure;
    const bool socket_timeout = state->socket_timeout;
    const bool send_inflight = transport.on_send == &h1_tls_sent<Loop>;
    const i64 kBufferedLen = transport.recv_buf.len();
    bool buffered_response_preserved = true;
    if (owner && ready && send_inflight && kBufferedLen != 0) {
        if ((!owner->upstream_recv_buf.write_avail() && !loop->alloc_upstream_buf(*owner)) ||
            kBufferedLen > range_int{owner->upstream_recv_buf.write_avail()}.value()) {
            buffered_response_preserved = false;
        } else {
            owner->upstream_recv_buf.append_up_to_capacity(transport.recv_buf.data(), kBufferedLen);
            transport.recv_buf.consume(kBufferedLen);
        }
    }
    SliceLease state_lease = transport.h1_tls_transport.take();
    if (transport.tls_engine.ssl) tls_engine_free(transport.tls_engine);
    if (transport.tls) {
        destroy_tls_session(transport.tls);
        transport.tls = nullptr;
    }
    destroy_tls_client_context(state->context);
    if (state_lease) state_lease.release(loop->pool);
    if (!owner) return;
    if (owner->h1_tls_upstream == transport_handle) owner->h1_tls_upstream = ConnHandle::invalid();
    owner->upstream_fd = -1;
    IoEvent failure{};
    failure.conn_id = owner->id;
    if (local_setup_failure) failure.aux = kLocalSubmitFailureAux;
    failure.type =
        !ready ? IoEventType::UpstreamConnect
        : send_inflight ||
                (owner->pending_handler_fn &&
                 yield_kind_matches_event(owner->pending_yield_kind, IoEventType::UpstreamSend))
            ? IoEventType::UpstreamSend
        : owner->on_upstream_recv ||
                (owner->pending_handler_fn &&
                 yield_kind_matches_event(owner->pending_yield_kind, IoEventType::UpstreamRecv))
            ? IoEventType::UpstreamRecv
            : IoEventType::UpstreamSend;
    failure.result = socket_timeout && owner->is_health_probe             ? -ETIMEDOUT
                     : clean && failure.type == IoEventType::UpstreamRecv ? 0
                                                                          : -ECONNRESET;
    // A failed handshake belongs to the connect continuation. After handshake,
    // a pending upload owns send failure; otherwise the response owns EOF.
    if (!buffered_response_preserved || !h1_tls_dispatch_owner_event(loop, *owner, failure))
        h1_tls_close_if_live(loop, owner_handle);
}

template <typename Loop>
bool h1_tls_recv(Loop* loop, Connection& owner) {
    auto* transport_ptr = h1_tls_owner_transport(loop, owner);
    auto* state = transport_ptr ? h1_tls_transport_state(*transport_ptr) : nullptr;
    if (!state || state->transport_handle != owner.h1_tls_upstream || !state->ready) return false;
    const ConnHandle owner_handle = state->owner_handle;
    const ConnHandle transport_handle = state->transport_handle;
    state->receiving = true;
    auto& transport = *transport_ptr;
    if (state->driving) return true;
    state->driving = true;
    const auto wants_recv = [&]() {
        return owner.on_upstream_recv ||
               (owner.pending_handler_fn &&
                yield_kind_matches_event(owner.pending_yield_kind, IoEventType::UpstreamRecv));
    };
    while (state->receiving && wants_recv() && transport.recv_buf.len() &&
           owner.upstream_recv_buf.write_avail()) {
        const i64 available = range_int{owner.upstream_recv_buf.write_avail()}.value();
        const i64 buffered = range_int{transport.recv_buf.len()}.value();
        const i64 n = buffered < available ? buffered : available;
        IoEvent received{};
        received.conn_id = owner.id;
        received.type = IoEventType::UpstreamRecv;
        if (!range_int{n}.to(&received.result)) {
            state->driving = false;
            return false;
        }
        owner.upstream_recv_buf.append_up_to_capacity(transport.recv_buf.data(), n);
        transport.recv_buf.consume(n);
        state->receiving = false;
        h1_tls_refresh_timer(loop, owner);
        const bool dispatched = h1_tls_dispatch_owner_event(loop, owner, received);
        // Re-validate both non-wrapping connection handles before touching
        // `state` or `transport`: the owner callback may have closed/detached
        // this sidecar and returned `state` to SlicePool.
        Connection* live_transport = h1_tls_resolve_conn(loop, transport_handle);
        Connection* live_owner = h1_tls_resolve_conn(loop, owner_handle);
        if (!live_transport || !live_owner || h1_tls_transport_state(*live_transport) != state ||
            live_owner->h1_tls_upstream != transport_handle)
            return true;
        if (!dispatched) {
            state->driving = false;
            return false;
        }
    }
    state->driving = false;
    if (!state->receiving || !wants_recv() || !owner.upstream_recv_buf.write_avail())
        return h1_tls_pause(loop, owner);
    if (state->eof && transport.recv_buf.len() == 0) {
        state->receiving = false;
        IoEvent end{};
        end.conn_id = owner.id;
        end.type = IoEventType::UpstreamRecv;
        return h1_tls_dispatch_owner_event(loop, owner, end);
    }
    transport.recv_paused_for_send = false;
    // For io_uring, keep the ciphertext receive callback installed. The
    // existing TLS driver delivers decrypted bytes to tls_pending_on_recv.
    if constexpr (requires { loop->tls_setup(transport); }) {
        transport.tls_pending_on_recv = &h1_tls_read<Loop>;
        const bool ssl_has_pending_plaintext =
            transport.tls_engine.ssl && SSL_pending(transport.tls_engine.ssl) > 0;
        if (!transport.tls_out_inflight &&
            (transport.tls_in_buf.len() || ssl_has_pending_plaintext)) {
            tls_process(loop, transport);
            return true;
        }
    } else
        transport.on_recv = &h1_tls_read<Loop>;
    return loop->submit_recv(transport);
}

template <typename Loop>
void h1_tls_read(void* lp, Connection& transport, IoEvent ev) {
    auto* loop = static_cast<Loop*>(lp);
    auto* state = h1_tls_transport_state(transport);
    if (!state) return;
    const ConnHandle transport_handle = state->transport_handle;
    if (!state->ready) {
        if (ev.result < 0) {
            state->socket_timeout = ev.result == -ETIMEDOUT;
            if (ev.aux == kLocalSubmitFailureAux) state->local_setup_failure = true;
            loop->close_conn(transport);
            return;
        }
        h1_tls_ready(loop, transport);
        return;
    }
    Connection* owner = h1_tls_resolve_owner(loop, state);
    if (ev.result < 0 && ev.result != -ENOBUFS) {
        if (ev.aux == kLocalSubmitFailureAux && owner && owner->is_health_probe)
            state->local_setup_failure = true;
        state->socket_timeout = ev.result == -ETIMEDOUT;
        loop->close_conn(transport);
        return;
    }
    if (ev.result == 0) state->eof = true;
    if (owner && state->receiving) {
        if (!h1_tls_recv(loop, *owner)) {
            Connection* live_transport = h1_tls_resolve_conn(loop, transport_handle);
            if (live_transport && live_transport->h1_tls_transport)
                loop->close_conn(*live_transport);
        }
    } else if (ev.result == -ENOBUFS) {
        if (!owner || !h1_tls_pause(loop, *owner)) h1_tls_close_if_live(loop, transport_handle);
    } else if (owner && !h1_tls_pause(loop, *owner))
        h1_tls_close_if_live(loop, transport_handle);
}

template <typename Loop>
void h1_tls_sent(void* lp, Connection& transport, IoEvent ev) {
    auto* loop = static_cast<Loop*>(lp);
    auto* state = h1_tls_transport_state(transport);
    if (!state) return;
    const ConnHandle transport_handle = state->transport_handle;
    Connection* owner = h1_tls_resolve_owner(loop, state);
    if (!owner) return;
    if (ev.result <= 0) {
        state->socket_timeout = ev.result == -ETIMEDOUT;
        if (ev.aux == kLocalSubmitFailureAux) state->local_setup_failure = true;
        loop->close_conn(transport);
        return;
    }
    transport.on_send = nullptr;
    ev.conn_id = owner->id;
    ev.type = IoEventType::UpstreamSend;
    h1_tls_refresh_timer(loop, *owner);
    if (!h1_tls_dispatch_owner_event(loop, *owner, ev))
        h1_tls_close_if_live(loop, transport_handle);
}

template <typename Loop>
[[nodiscard]] bool h1_tls_send(Loop* loop, Connection& owner, const u8* bytes, i64 length) {
    auto* transport_ptr = h1_tls_owner_transport(loop, owner);
    auto* state = transport_ptr ? h1_tls_transport_state(*transport_ptr) : nullptr;
    if (!state || state->transport_handle != owner.h1_tls_upstream || !state->ready || length <= 0)
        return false;
    auto& transport = *transport_ptr;
    // Never give a child SQE an owner-buffer pointer: owner teardown may
    // release its request/config while child cancellation is still draining.
    const i64 n = length < transport.send_buf.capacity() ? length : transport.send_buf.capacity();
    transport.send_buf.reset();
    transport.send_buf.append_up_to_capacity(bytes, n);
    transport.on_send = &h1_tls_sent<Loop>;
    return client_send(loop, transport, transport.send_buf.data(), n);
}

template <typename Loop>
void h1_tls_connected(void* lp, Connection& transport, IoEvent ev) {
    auto* loop = static_cast<Loop*>(lp);
    auto* state = h1_tls_transport_state(transport);
    if (!state) return;
    // TCP is complete; the configured connect deadline does not cover TLS.
    Connection* owner = h1_tls_resolve_owner(loop, state);
    if (owner && owner->connect_timeout_episode != 0 &&
        owner->connect_timeout_episode == state->owner_upstream_episode &&
        owner->upstream_episode == state->owner_upstream_episode) {
        owner->connect_timeout_episode = 0;
        h1_tls_refresh_timer(loop, *owner);
    }
    if (ev.result < 0) {
        state->socket_timeout = ev.result == -ETIMEDOUT;
        state->local_setup_failure = ev.aux == kLocalSubmitFailureAux;
        loop->close_conn(transport);
        return;
    }
    if constexpr (requires { loop->backend.detach_upstream(transport, &transport.fd); }) {
        i32 fd = -1;
        if (!loop->backend.detach_upstream(transport, &fd)) {
            loop->close_conn(transport);
            return;
        }
        transport.fd = fd;
    } else {
        transport.fd = transport.upstream_fd;
        transport.upstream_fd = -1;
    }
    transport.on_upstream_send = nullptr;
    const auto& tls = state->tls_spec;
    if constexpr (requires { loop->tls_setup(transport, &state->context, tls.server_name); }) {
        if (!loop->tls_setup(transport, &state->context, tls.server_name)) {
            state->local_setup_failure = true;
            loop->close_conn(transport);
            return;
        }
        transport.tls_pending_on_recv = &h1_tls_read<Loop>;
        tls_process(loop, transport);
    } else {
        auto ssl = create_tls_client_ssl(state->context, transport.fd, tls.server_name);
        if (!ssl) {
            state->local_setup_failure = true;
            loop->close_conn(transport);
            return;
        }
        transport.tls = ssl.value();
        transport.tls_active = true;
        transport.on_recv = &h1_tls_read<Loop>;
        if (!loop->submit_recv(transport)) {
            state->local_setup_failure = true;
            loop->close_conn(transport);
        }
    }
}

template <typename Loop>
bool h1_tls_connect(Loop* loop, Connection& owner, const void* addr, u32 addr_len) {
    // Strict read-deadline profiles require parent-owned kernel receive tokens.
    // Until that contract includes TLS transports, fail before connecting to the origin
    // rather than silently replacing the configured deadline with the wheel.
    if (owner.response_read_deadline_seconds != 0) return false;
    if (owner.h1_tls_upstream) h1_tls_detach(loop, owner);
    auto* transport = loop->alloc_conn();
    if (!transport) return false;
    LiveHandlerGeneration next_generation;
    if (!try_next_handler_generation(range_int{transport->handler_gen}, next_generation)) {
        loop->free_conn(*transport);
        return false;
    }
    transport->handler_gen = next_generation.to<decltype(transport->handler_gen)>();
    SliceLease state_lease = loop->pool.alloc_lease();
    if (!state_lease) {
        loop->free_conn(*transport);
        return false;
    }
    const ConnHandle owner_handle = h1_tls_conn_handle_of(loop, owner);
    const ConnHandle transport_handle = h1_tls_conn_handle_of(loop, *transport);
    if (!owner_handle.valid() || !transport_handle.valid()) {
        state_lease.release(loop->pool);
        loop->free_conn(*transport);
        return false;
    }
    static_assert(sizeof(H1TlsUpstream) <= SlicePool::kSliceSize);
    auto* state = state_lease.as<H1TlsUpstream>();
    *state = {};
    state->owner_handle = owner_handle;
    state->transport_handle = transport_handle;
    state->owner_upstream_episode = owner.upstream_episode;
    const auto& upstream = owner.request_config.config_ptr()->upstreams[owner.upstream_idx];
    state->tls_spec = upstream.tls;
    if (owner.is_health_probe && upstream.hc_https_sni_len) {
        const auto sni_end = range_int{upstream.hc_https_sni_len} + range_constant<1>();
        for (::safecpp::range_int<0> i; i < sni_end.value(); ++i)
            state->tls_spec.server_name[i.index()] = upstream.hc_https_sni[i.index()];
    }
    if (!init_tls_client_context(state->context, state->tls_spec, false)) {
        state_lease.release(loop->pool);
        loop->free_conn(*transport);
        return false;
    }
    // The child connect can outlive its owner, including a probe on reload.
    transport->send_buf.reset();
    transport->send_buf.append_up_to_capacity(reinterpret_cast<const u8*>(addr), addr_len);
    transport->h1_tls_transport.store_into_empty(state_lease.transfer());
    state = h1_tls_transport_state(*transport);
    owner.h1_tls_upstream = transport_handle;
    transport->on_close = &h1_tls_closed<Loop>;
    transport->set_metrics_client(false);
    transport->state = ConnState::Proxying;
    transport->proxy_resp_started = true;  // its timer closes the transport, not an HTTP response
    transport->request_config = owner.is_health_probe ? PinnedConfigSlot{} : owner.request_config;
    transport->upstream_idx = owner.upstream_idx;
    transport->upstream_fd = owner.upstream_fd;
    transport->on_upstream_send = &h1_tls_connected<Loop>;
    // A TLS handshake can take longer than a TCP connect. Keep an admitted
    // request body in the socket until the initial write can drain recv_buf.
    if (owner.request_body_incomplete() && owner.on_upstream_send == &on_upstream_connected<Loop>) {
        owner.recv_paused_for_send = true;
        bool paused = true;
        if constexpr (requires { loop->pause_recv(owner); })
            paused = loop->pause_recv(owner);
        else if constexpr (requires { loop->backend.pause_recv(owner.id, true); })
            loop->backend.pause_recv(owner.id, true);
        else
            paused = false;
        if (!paused) {
            owner.h1_tls_upstream = ConnHandle::invalid();
            state->owner_handle = ConnHandle::invalid();
            owner.upstream_fd = -1;
            loop->close_conn(*transport);
            return false;
        }
    }
    h1_tls_refresh_timer(loop, owner);
    // Bypass the logical adapter: the transport owns the actual connect CQE.
    if (!loop->submit_connect_impl(*transport, transport->send_buf.data(), addr_len)) {
        owner.h1_tls_upstream = ConnHandle::invalid();
        state->owner_handle = ConnHandle::invalid();
        owner.upstream_fd = -1;
        loop->close_conn(*transport);
        return false;
    }
    return true;
}

}  // namespace rut
