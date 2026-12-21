#pragma once

#include "rut/common/linear_type.h"
#include "rut/common/range_int.h"
#include "rut/common/trap.h"
#include "rut/common/types.h"
#include "rut/runtime/chunked_parser.h"

namespace rut {

struct KeepAliveLedger;
struct KeepAlivePermitFixture;

enum class Http1BodyFraming : u8 {
    None,
    ContentLength,
    Chunked,
    UntilClose,
};

// Complete physical framing snapshot required before an HTTP/1.1 connection
// may transition from a completed response back to reading/dispatching a
// successor request.
//
// Centralizing every body-completion and abandonment check here ensures no
// response callback can reuse a connection while unread request-body bytes
// remain or after mid-stream body abandonment (HTTP Request Smuggling /
// body-discard lifecycle hazards).
struct Http1KeepAliveBoundaryInput {
    bool is_http11 = false;
    bool keep_alive = false;
    bool loop_draining = false;
    bool req_malformed = false;
    bool req_body_abandoned = false;
    Http1BodyFraming body_framing = Http1BodyFraming::None;
    i64 req_body_remaining = 0;
    ChunkedParser::State req_chunk_state = ChunkedParser::State::Size;

    [[nodiscard]] constexpr bool is_reusable() const {
        if (!is_http11 || !keep_alive || loop_draining || req_malformed || req_body_abandoned)
            return false;
        switch (body_framing) {
            case Http1BodyFraming::None:
                return req_body_remaining == 0;
            case Http1BodyFraming::ContentLength:
                return req_body_remaining == 0;
            case Http1BodyFraming::Chunked:
                return req_chunk_state == ChunkedParser::State::Complete && req_body_remaining == 0;
            case Http1BodyFraming::UntilClose:
                return false;
        }
        return false;
    }
};

// Compile-time unforgeable linear proof that a specific HTTP/1.1 connection
// has settled its current request's body framing and is eligible for
// keep-alive reuse (either pipelined dispatch or arming the next header read).
//
// Only KeepAliveLedger::try_prove_http1_keep_alive() can mint a valid
// KeepAlivePermit. With Clang -Wconsumed -Werror=consumed:
//   1. Callers must test `if (!permit)` before passing it to a reuse sink.
//   2. Every control-flow path must consume a valid permit (via transfer()
//      into transition_to_reading_next_http1_header() / pipeline_dispatch(),
//      or explicit dismiss() if reuse is aborted after proving).
//   3. Reusing a connection without a valid permit, forging a permit, or
//      double-consuming a permit fails at compile time.
class RUT_CONSUMABLE(unknown) KeepAlivePermit {
    struct ProvenTag {};

    i64 conn_id_value = -1;
    bool proven = false;

    KeepAlivePermit(i64 id, bool is_proven) : conn_id_value(id), proven(is_proven) {
        if (is_proven && id < 0) RUT_TRAP("KeepAlivePermit created with negative connection id");
    }

    RUT_RETURN_TYPESTATE(unconsumed)
    KeepAlivePermit(ProvenTag, i64 id) : conn_id_value(id), proven(true) {
        if (id < 0) RUT_TRAP("KeepAlivePermit created with negative connection id");
    }

    friend struct KeepAliveLedger;

public:
    RUT_RETURN_TYPESTATE(consumed) KeepAlivePermit() = default;
    KeepAlivePermit(const KeepAlivePermit&) = delete;
    [[nodiscard]] KeepAlivePermit& operator=(const KeepAlivePermit&) = delete;
    // Delete move operations so Clang -Wconsumed tracks ownership transfer
    // through transfer() or a RUT_CONSUME_PARAM KeepAlivePermit&& sink.
    KeepAlivePermit(KeepAlivePermit&&) = delete;
    [[nodiscard]] KeepAlivePermit& operator=(KeepAlivePermit&&) = delete;

    RUT_CALLABLE_WHEN(consumed)
    ~KeepAlivePermit() {
        if (proven) RUT_TRAP("KeepAlivePermit destroyed while unconsumed");
    }

    RUT_TEST_TYPESTATE(unconsumed)
    [[nodiscard]] explicit operator bool() const { return proven; }

    RUT_CALLABLE_WHEN(unconsumed)
    [[nodiscard]] i64 conn_id() const { return conn_id_value; }

    RUT_CALLABLE_WHEN(unconsumed)
    RUT_SET_TYPESTATE(consumed)
    RUT_RETURN_TYPESTATE(unconsumed)
    [[nodiscard]] KeepAlivePermit transfer() {
        const i64 kId = conn_id_value;
        conn_id_value = -1;
        proven = false;
        return KeepAlivePermit{ProvenTag{}, kId};
    }

    // Consume this permit inside the single HTTP/1.1 reuse sink and return the
    // verified connection id for defense-in-depth identity matching.
    RUT_CALLABLE_WHEN(unconsumed)
    RUT_SET_TYPESTATE(consumed)
    [[nodiscard]] i64 consume() {
        const i64 kId = conn_id_value;
        conn_id_value = -1;
        proven = false;
        return kId;
    }

    // Explicitly retire a valid permit when reuse is aborted (e.g. pipeline
    // limit exceeded or buffer recovery failed after proving the boundary).
    RUT_CALLABLE_WHEN(unconsumed)
    RUT_SET_TYPESTATE(consumed)
    void dismiss() {
        conn_id_value = -1;
        proven = false;
    }
};

struct KeepAliveLedger {
    template <typename Conn>
    [[nodiscard]] static KeepAlivePermit try_prove_http1_keep_alive(const Conn& conn,
                                                                    bool loop_draining) {
        Http1KeepAliveBoundaryInput input{};
        input.is_http11 = (conn.protocol == decltype(conn.protocol)::Http11);
        input.keep_alive = conn.keep_alive;
        input.loop_draining = loop_draining;
        input.req_malformed = conn.req_malformed;
        input.req_body_abandoned = conn.req_body_abandoned;
        switch (conn.req_body_mode) {
            case decltype(conn.req_body_mode)::None:
                input.body_framing = Http1BodyFraming::None;
                break;
            case decltype(conn.req_body_mode)::ContentLength:
                input.body_framing = Http1BodyFraming::ContentLength;
                break;
            case decltype(conn.req_body_mode)::Chunked:
                input.body_framing = Http1BodyFraming::Chunked;
                break;
            case decltype(conn.req_body_mode)::UntilClose:
                input.body_framing = Http1BodyFraming::UntilClose;
                break;
        }
        input.req_body_remaining = conn.req_body_remaining;
        input.req_chunk_state = conn.req_chunk_parser.state;
        return try_prove_from_input(range_int{conn.id}.value(), input);
    }

private:
    friend struct KeepAlivePermitFixture;

    [[nodiscard]] static KeepAlivePermit try_prove_from_input(
        i64 conn_id, const Http1KeepAliveBoundaryInput& input) {
        if (conn_id < 0 || !input.is_reusable()) return KeepAlivePermit{-1, false};
        return KeepAlivePermit{conn_id, true};
    }
};

}  // namespace rut
