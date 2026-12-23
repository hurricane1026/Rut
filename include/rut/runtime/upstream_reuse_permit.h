#pragma once

#include "rut/common/linear_type.h"
#include "rut/common/range_int.h"
#include "rut/common/trap.h"
#include "rut/common/types.h"
#include "rut/runtime/chunked_parser.h"
#include "rut/runtime/keep_alive_permit.h"

namespace rut {

struct UpstreamReuseLedger;
struct UpstreamReusePermitFixture;

// Complete physical framing and lifecycle snapshot required before an HTTP/1.1
// upstream proxy socket may be returned to the per-shard UpstreamPool for reuse.
//
// Centralizing every request-body, response-body, upload-delivery, quarantine,
// config-epoch, and residual-byte check here ensures no proxy completion path
// can park a desynchronized or half-finished upstream socket in the idle pool
// (cross-request upstream response/request desync).
struct UpstreamReuseBoundaryInput {
    bool has_live_fd = false;
    bool h1_tls_upstream = false;
    bool upstream_keep_alive = false;
    bool upstream_abandoned = false;
    bool loop_draining = false;
    bool config_matches = false;
    bool req_malformed = false;
    bool req_wants_upgrade = false;
    bool has_strict_response_policy = false;
    bool upstream_request_incomplete = false;
    bool upstream_connect_armed = false;
    bool upstream_send_armed = false;
    bool upstream_recv_close_quarantine = false;
    bool upstream_episode_quarantined = false;
    bool has_deferred_idle_return = false;
    i64 upstream_recv_buf_len = 0;

    Http1BodyFraming req_body_framing = Http1BodyFraming::None;
    i64 req_body_remaining = 0;
    ChunkedParser::State req_chunk_state = ChunkedParser::State::Size;

    Http1BodyFraming resp_body_framing = Http1BodyFraming::None;
    i64 resp_body_remaining = 0;
    ChunkedParser::State resp_chunk_state = ChunkedParser::State::Size;

    [[nodiscard]] static constexpr bool body_settled(Http1BodyFraming framing,
                                                     i64 remaining,
                                                     ChunkedParser::State chunk_state) {
        switch (framing) {
            case Http1BodyFraming::None:
            case Http1BodyFraming::ContentLength:
                return remaining == 0;
            case Http1BodyFraming::Chunked:
                return chunk_state == ChunkedParser::State::Complete && remaining == 0;
            case Http1BodyFraming::UntilClose:
                return false;
        }
        return false;
    }

    [[nodiscard]] constexpr bool is_reusable() const {
        if (!has_live_fd || h1_tls_upstream || !upstream_keep_alive || upstream_abandoned ||
            loop_draining || !config_matches || req_malformed || req_wants_upgrade ||
            has_strict_response_policy || upstream_request_incomplete || upstream_connect_armed ||
            upstream_send_armed || upstream_recv_close_quarantine || upstream_episode_quarantined ||
            has_deferred_idle_return || upstream_recv_buf_len != 0)
            return false;
        return body_settled(req_body_framing, req_body_remaining, req_chunk_state) &&
               body_settled(resp_body_framing, resp_body_remaining, resp_chunk_state);
    }
};

// Compile-time unforgeable linear proof that a specific Connection's upstream
// HTTP/1.1 socket has settled both request and response framing on the active
// configuration and is safe to hand to return_idle_upstream().
//
// Only UpstreamReuseLedger::try_prove_upstream_reuse() can mint a valid
// UpstreamReusePermit. With Clang -Wconsumed -Werror=consumed:
//   1. Callers MUST branch on `if (permit)` before passing it to
//      return_idle_upstream().
//   2. Every control-flow path MUST consume a valid permit (via transfer()
//      into return_idle_upstream(), or explicit dismiss() if reuse is aborted).
//   3. Parking an upstream socket without a permit, forging a permit, copying,
//      leaking, or double-consuming a permit fails at compile time.
class RUT_CONSUMABLE(unknown) UpstreamReusePermit {
    struct ProvenTag {};

    i64 conn_id_value = -1;
    bool proven = false;

    UpstreamReusePermit(i64 id, bool is_proven) : conn_id_value(id), proven(is_proven) {
        if (is_proven && id < 0)
            RUT_TRAP("UpstreamReusePermit created with negative connection id");
    }

    RUT_RETURN_TYPESTATE(unconsumed)
    UpstreamReusePermit(ProvenTag, i64 id) : conn_id_value(id), proven(true) {
        if (id < 0) RUT_TRAP("UpstreamReusePermit created with negative connection id");
    }

    friend struct UpstreamReuseLedger;

public:
    RUT_RETURN_TYPESTATE(consumed) UpstreamReusePermit() = default;
    UpstreamReusePermit(const UpstreamReusePermit&) = delete;
    [[nodiscard]] UpstreamReusePermit& operator=(const UpstreamReusePermit&) = delete;
    UpstreamReusePermit(UpstreamReusePermit&&) = delete;
    [[nodiscard]] UpstreamReusePermit& operator=(UpstreamReusePermit&&) = delete;

    RUT_CALLABLE_WHEN(consumed)
    ~UpstreamReusePermit() {
        if (proven) RUT_TRAP("UpstreamReusePermit destroyed while unconsumed");
    }

    RUT_TEST_TYPESTATE(unconsumed)
    [[nodiscard]] explicit operator bool() const { return proven; }

    RUT_CALLABLE_WHEN(unconsumed)
    [[nodiscard]] i64 conn_id() const { return conn_id_value; }

    RUT_CALLABLE_WHEN(unconsumed)
    RUT_SET_TYPESTATE(consumed)
    RUT_RETURN_TYPESTATE(unconsumed)
    [[nodiscard]] UpstreamReusePermit transfer() {
        const i64 kId = conn_id_value;
        conn_id_value = -1;
        proven = false;
        return UpstreamReusePermit{ProvenTag{}, kId};
    }

    RUT_CALLABLE_WHEN(unconsumed)
    RUT_SET_TYPESTATE(consumed)
    [[nodiscard]] i64 consume() {
        const i64 kId = conn_id_value;
        conn_id_value = -1;
        proven = false;
        return kId;
    }

    RUT_CALLABLE_WHEN(unconsumed)
    RUT_SET_TYPESTATE(consumed)
    void dismiss() {
        conn_id_value = -1;
        proven = false;
    }
};

struct UpstreamReuseLedger {
    template <typename Mode>
    [[nodiscard]] static constexpr Http1BodyFraming map_body_mode(Mode mode) {
        switch (mode) {
            case Mode::None:
                return Http1BodyFraming::None;
            case Mode::ContentLength:
                return Http1BodyFraming::ContentLength;
            case Mode::Chunked:
                return Http1BodyFraming::Chunked;
            case Mode::UntilClose:
                return Http1BodyFraming::UntilClose;
        }
        return Http1BodyFraming::UntilClose;
    }

    template <typename Conn, typename ConfigPtr>
    [[nodiscard]] static UpstreamReusePermit try_prove_upstream_reuse(const Conn& conn,
                                                                      bool check_config,
                                                                      const ConfigPtr* cur_config,
                                                                      bool loop_draining) {
        UpstreamReuseBoundaryInput input{};
        input.has_live_fd = conn.upstream_fd >= 0;
        input.h1_tls_upstream = conn.h1_tls_upstream.valid();
        input.upstream_keep_alive = conn.upstream_keep_alive;
        input.upstream_abandoned = conn.upstream_abandoned;
        input.loop_draining = loop_draining;
        input.config_matches = !check_config || (conn.request_config.config_ptr() == cur_config);
        input.req_malformed = conn.req_malformed;
        input.req_wants_upgrade = conn.req_wants_upgrade;
        input.has_strict_response_policy = conn.response_policy_id != 0;
        input.upstream_request_incomplete = conn.upstream_request_incomplete;
        input.upstream_connect_armed = conn.upstream_connect_armed;
        input.upstream_send_armed = conn.upstream_send_armed;
        input.upstream_recv_close_quarantine = conn.upstream_recv_close_quarantine;
        input.upstream_episode_quarantined = conn.upstream_episode_quarantined;
        input.has_deferred_idle_return = conn.idle_return_fd >= 0;
        input.upstream_recv_buf_len = range_int{conn.upstream_recv_buf.len()}.value();
        input.req_body_framing = map_body_mode(conn.req_body_mode);
        input.req_body_remaining = conn.req_body_remaining;
        input.req_chunk_state = conn.req_chunk_parser.state;
        input.resp_body_framing = map_body_mode(conn.resp_body_mode);
        input.resp_body_remaining = conn.resp_body_remaining;
        input.resp_chunk_state = conn.resp_chunk_parser.state;
        return try_prove_from_input(range_int{conn.id}.value(), input);
    }

private:
    friend struct UpstreamReusePermitFixture;

    [[nodiscard]] static UpstreamReusePermit try_prove_from_input(
        i64 conn_id, const UpstreamReuseBoundaryInput& input) {
        if (conn_id < 0 || !input.is_reusable()) return UpstreamReusePermit{-1, false};
        return UpstreamReusePermit{conn_id, true};
    }
};

}  // namespace rut
