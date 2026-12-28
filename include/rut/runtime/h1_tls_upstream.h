#pragma once

#include "rut/common/checked_arithmetic.h"
#include "rut/runtime/connection.h"
#include "rut/runtime/http2_conn.h"
#include "rut/runtime/pool_handle.h"
#include "rut/runtime/tls.h"

namespace rut {

// CPU-only sidecar, allocated from one shard-local SlicePool slice. The
// transport Connection owns the kernel buffers through the ordinary close
// ledger, including io_uring CQEs that outlive logical request teardown.
struct H1TlsUpstream {
    TlsClientContext context{};
    UpstreamTlsSpec tls_spec{};
    ConnHandle owner_handle = ConnHandle::invalid();
    ConnHandle transport_handle = ConnHandle::invalid();
    u32 owner_upstream_episode = 0;
    u64 parked_at_us = 0;
    bool response_framing_valid = false;
    bool borrowed_once = false;
    bool local_setup_failure = false;
    bool socket_timeout = false;
    bool ready = false;
    bool receiving = false;
    bool driving = false;
    bool eof = false;
};

[[nodiscard]] inline bool h1_tls_idle_expired(u64 now, u64 parked) {
    u64 elapsed = 0;
    return now == 0 || now == UINT64_MAX || parked == 0 || sub_overflow(now, parked, &elapsed) ||
           elapsed >= 1'000'000;
}

template <typename Loop>
[[nodiscard]] bool h1_tls_idle_child_clean(Loop*, Connection&, ConnHandle);

template <typename Loop>
[[nodiscard]] inline Connection* h1_tls_resolve_conn(Loop* loop, ConnHandle handle) {
    if (loop == nullptr || !handle.valid()) return nullptr;
    if constexpr (requires { loop->resolve_conn(handle); }) {
        return loop->resolve_conn(handle);
    } else {
        return nullptr;
    }
}

template <typename Loop>
[[nodiscard]] inline ConnHandle h1_tls_conn_handle_of(Loop* loop, const Connection& c) {
    if (loop == nullptr) return ConnHandle::invalid();
    if constexpr (requires { loop->conn_handle_of(c); }) {
        return loop->conn_handle_of(c);
    } else {
        return ConnHandle::invalid();
    }
}

template <typename Loop>
[[nodiscard]] inline Connection* h1_tls_resolve_owner(Loop* loop, const H1TlsUpstream* state) {
    if (state == nullptr) return nullptr;
    return h1_tls_resolve_conn(loop, state->owner_handle);
}

template <typename Loop>
[[nodiscard]] inline Connection* h1_tls_resolve_transport(Loop* loop, const H1TlsUpstream* state) {
    if (state == nullptr) return nullptr;
    return h1_tls_resolve_conn(loop, state->transport_handle);
}

template <typename Loop>
inline void h1_tls_close_if_live(Loop* loop, ConnHandle handle) {
    if (Connection* live = h1_tls_resolve_conn(loop, handle)) {
        if constexpr (requires { loop->close_conn(*live); }) loop->close_conn(*live);
    }
}

[[nodiscard]] inline H1TlsUpstream* h1_tls_transport_state(const Connection& transport) {
    return transport.h1_tls_transport.as<H1TlsUpstream>();
}

template <typename Loop>
[[nodiscard]] inline Connection* h1_tls_owner_transport(Loop* loop, const Connection& owner) {
    if (!owner.h1_tls_upstream.valid()) return nullptr;
    Connection* transport = h1_tls_resolve_conn(loop, owner.h1_tls_upstream);
    if (!transport || transport->h1_tls_transport.empty()) return nullptr;
    return transport;
}

template <typename Loop>
[[nodiscard]] inline H1TlsUpstream* h1_tls_owner_state(Loop* loop, const Connection& owner) {
    Connection* transport = h1_tls_owner_transport(loop, owner);
    if (!transport) return nullptr;
    auto* state = h1_tls_transport_state(*transport);
    if (!state || state->transport_handle != owner.h1_tls_upstream) return nullptr;
    const ConnHandle owner_handle = h1_tls_conn_handle_of(loop, owner);
    if (owner_handle.valid() && state->owner_handle != owner_handle) return nullptr;
    return state;
}

inline void h1_tls_mark_local_setup_failure(Connection& transport) {
    if (auto* state = h1_tls_transport_state(transport)) state->local_setup_failure = true;
}

inline void h1_tls_mark_socket_timeout(Connection& transport, i32 result) {
    if (result == -ETIMEDOUT) {
        if (auto* state = h1_tls_transport_state(transport)) state->socket_timeout = true;
    }
}

template <typename Loop>
void h1_tls_connected(void*, Connection&, IoEvent);
template <typename Loop>
bool h1_tls_connect(Loop*, Connection&, const void*, u32);
template <typename Loop>
[[nodiscard]] bool h1_tls_send(Loop*, Connection&, const u8*, i64);
template <typename Loop>
bool h1_tls_recv(Loop*, Connection&);
template <typename Loop>
bool h1_tls_pause(Loop*, Connection&);
template <typename Loop>
void h1_tls_detach(Loop*, Connection&);
template <typename Loop>
bool h1_tls_dispatch_owner_event(Loop*, Connection&, IoEvent);
// Logical completions bypass the concrete backend dispatcher. Preserve its
// request timer policy on the owner; the transport never owns a separate wheel
// deadline that could race the request's 504 or a throttle window.
template <typename Loop>
void h1_tls_refresh_timer(Loop* loop, Connection& owner) {
    if constexpr (requires { loop->timer.refresh(&owner, loop->upstream_timeout); }) {
        if (!owner.is_health_probe && owner.connect_timeout_episode == 0 &&
            !owner.response_header_timeout_armed && !owner.throttle_paused &&
            !owner.ws_shutdown_deadline_armed) {
            const Http2Conn* h2 = resolve_h2(loop, owner);
            loop->timer.refresh(&owner,
                                h2 && (h2->grpc.active || h2->grpc.upstream) ? 1
                                : owner.state == ConnState::Proxying ? loop->upstream_timeout
                                                                     : loop->keepalive_timeout);
        }
    }
}

template <typename Loop>
void h1_tls_ready(Loop* loop, Connection& transport) {
    auto* state = h1_tls_transport_state(transport);
    if (!state || state->ready || (transport.tls_engine.ssl && transport.tls_out_inflight)) return;
    SSL* ssl = transport.tls_engine.ssl ? transport.tls_engine.ssl : transport.tls;
    if (!tls_client_peer_valid(ssl, false)) {
        loop->close_conn(transport);
        return;
    }
    state->ready = true;
    const ConnHandle transport_handle = state->transport_handle;
    auto* owner = h1_tls_resolve_owner(loop, state);
    if (!owner) {
        loop->close_conn(transport);
        return;
    }
    IoEvent connected{};
    connected.conn_id = owner->id;
    connected.type = IoEventType::UpstreamConnect;
    h1_tls_refresh_timer(loop, *owner);
    if (!h1_tls_dispatch_owner_event(loop, *owner, connected))
        h1_tls_close_if_live(loop, transport_handle);
}

}  // namespace rut
